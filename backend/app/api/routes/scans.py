import asyncio
import json
import logging
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Query, WebSocket, WebSocketDisconnect, status
from sqlalchemy import func, select
from starlette.concurrency import run_in_threadpool

from app.api.deps import DB, AppSettings, ClientIP, RedisDep
from app.api.routes.targets import check_target
from app.api.schemas import Page, ScanIn, ScanOut, ScanProgress
from app.core.config import get_settings
from app.core.security import CurrentPrincipal, authenticate_token
from app.db.session import _session_factory
from app.models import ScanJob, Target
from app.models.scan import ACTIVE_STATUSES, TERMINAL_STATUSES
from app.services.audit import audit
from app.worker import dispatch, progress

log = logging.getLogger(__name__)
router = APIRouter(prefix="/scans", tags=["scans"])
ws_router = APIRouter(tags=["scans"])  # WebSocket은 HTTPBearer를 쓸 수 없어 별도 라우터에서 직접 인증


def _not_found() -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, {"code": "not_found", "message": "scan not found"})


def to_out(job: ScanJob, redis) -> ScanOut:
    out = ScanOut.model_validate(job)
    out.target_value = str(job.target.value) if job.target else None
    if job.status in ACTIVE_STATUSES:
        live = progress.read_progress(redis, job.id)
        if live:
            out.progress = ScanProgress.model_validate(live)
        out.cancel_requested = progress.is_cancel_requested(redis, job.id)
    return out


@router.post("", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
def create_scan(body: ScanIn, db: DB, redis: RedisDep, settings: AppSettings, principal: CurrentPrincipal, ip: ClientIP) -> ScanOut:
    target = db.get(Target, body.target_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, {"code": "not_found", "message": "target not found"})
    # 등록 이후 스코프가 바뀌었을 수 있으므로 요청 시점에 다시 검사한다
    check_target(db, str(target.value), settings)

    # 같은 대상의 동시 스캔 방지 (대상 행 잠금으로 경쟁 상태 차단)
    db.execute(select(Target.id).where(Target.id == target.id).with_for_update())
    active = db.scalar(select(ScanJob.id).where(ScanJob.target_id == target.id, ScanJob.status.in_(ACTIVE_STATUSES)))
    if active:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {"code": "scan_active", "message": f"이미 진행 중인 스캔이 있습니다 (id={active})."},
        )

    job = ScanJob(target_id=target.id, profile=body.profile, status="queued", requested_by=principal.subject,
                  progress=progress.initial_progress())  # fmt: skip
    db.add(job)
    db.flush()
    audit(db, actor=principal.subject, action="scan.create", object_type="scan_job", object_id=job.id,
          detail={"target": str(target.value), "profile": body.profile}, client_ip=ip)  # fmt: skip
    db.commit()

    try:
        job.celery_task_id = dispatch.enqueue_scan(job.id)
    except Exception as e:
        log.exception("enqueue failed for scan %s", job.id)
        job.status, job.error, job.finished_at = "failed", "queue unavailable", datetime.now(UTC)
        db.commit()
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            {"code": "queue_unavailable", "message": "작업 큐에 연결할 수 없습니다."},
        ) from e
    progress.write_progress(redis, job.id, progress.initial_progress())
    db.commit()
    db.refresh(job)
    return to_out(job, redis)


@router.get("", response_model=Page[ScanOut])
def list_scans(
    db: DB,
    redis: RedisDep,
    target_id: int | None = None,
    status_: str | None = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    q = select(ScanJob)
    if target_id is not None:
        q = q.where(ScanJob.target_id == target_id)
    if status_:
        q = q.where(ScanJob.status == status_)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    jobs = db.scalars(q.order_by(ScanJob.id.desc()).limit(limit).offset(offset)).all()
    return {"items": [to_out(j, redis) for j in jobs], "total": total, "limit": limit, "offset": offset}


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, db: DB, redis: RedisDep) -> ScanOut:
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise _not_found()
    return to_out(job, redis)


@router.post("/{scan_id}/cancel", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
def cancel_scan(scan_id: int, db: DB, redis: RedisDep, principal: CurrentPrincipal, ip: ClientIP) -> ScanOut:
    job = db.get(ScanJob, scan_id, with_for_update=True)
    if job is None:
        raise _not_found()
    if job.status in TERMINAL_STATUSES:
        raise HTTPException(status.HTTP_409_CONFLICT, {"code": "already_finished", "message": f"이미 종료된 스캔입니다 ({job.status})."})

    progress.request_cancel(redis, job.id)  # 실행 중이면 워커가 1초 안에 감지하고 도구 프로세스를 종료
    previous = job.status
    if job.status == "queued":  # 아직 시작 전: 즉시 취소
        job.status, job.finished_at = "cancelled", datetime.now(UTC)
        state = progress.read_progress(redis, job.id) or progress.initial_progress()
        state["status"] = "cancelled"
        job.progress = state
        progress.write_progress(redis, job.id, state)
        if job.celery_task_id:
            try:
                dispatch.revoke(job.celery_task_id)
            except Exception:
                log.warning("revoke failed for %s", job.celery_task_id)
    audit(db, actor=principal.subject, action="scan.cancel", object_type="scan_job", object_id=job.id,
          detail={"status_before": previous}, client_ip=ip)  # fmt: skip
    db.commit()
    db.refresh(job)
    return to_out(job, redis)


# ── WebSocket: /api/v1/ws/scans/{id} ─────────────────────────────

WS_AUTH_TIMEOUT_S = 5
WS_POLL_S = 1.0
WS_POLICY_VIOLATION = 1008


def _load_job_state(scan_id: int) -> tuple[str, dict] | None:
    with _session_factory()() as db:
        job = db.get(ScanJob, scan_id)
        if job is None:
            return None
        if job.status in ACTIVE_STATUSES:
            live = progress.read_progress(progress.get_redis(), scan_id)
            return job.status, (live or job.progress)
        return job.status, job.progress


@ws_router.websocket("/ws/scans/{scan_id}")
async def scan_progress_ws(websocket: WebSocket, scan_id: int) -> None:
    """진행률 스트림. 인증: Authorization 헤더, 또는 연결 직후 첫 메시지 {"token": "..."}.
    (URL 쿼리에 토큰을 넣으면 프록시 로그에 남으므로 지원하지 않는다)"""
    settings = get_settings()
    await websocket.accept()
    token = None
    header = websocket.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        token = header[7:]
    else:
        try:
            msg = await asyncio.wait_for(websocket.receive_text(), timeout=WS_AUTH_TIMEOUT_S)
            token = json.loads(msg).get("token")
        except (TimeoutError, ValueError, AttributeError, WebSocketDisconnect):
            token = None
    if authenticate_token(token, settings) is None:
        await websocket.close(code=WS_POLICY_VIOLATION, reason="unauthorized")
        return

    last = None
    try:
        while True:
            state = await run_in_threadpool(_load_job_state, scan_id)
            if state is None:
                await websocket.close(code=WS_POLICY_VIOLATION, reason="not found")
                return
            job_status, prog = state
            payload = {"scan_id": scan_id, "status": job_status, "progress": prog}
            if payload != last:
                await websocket.send_json(payload)
                last = payload
            if job_status in TERMINAL_STATUSES:
                await websocket.close(code=1000)
                return
            await asyncio.sleep(WS_POLL_S)
    except WebSocketDisconnect:
        return
