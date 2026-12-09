import asyncio
import json
import logging
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Response, WebSocket, WebSocketDisconnect, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from sqlalchemy import func, select
from starlette.concurrency import run_in_threadpool

from app.api.deps import DB, AppSettings, ClientIP, RedisDep
from app.api.deps import normalize_ip as _valid_ip
from app.api.schemas import Page, ScanIn, ScanOut, ScanProgress
from app.core.config import get_settings
from app.core.security import Operator, Principal, Viewer, authenticate_token
from app.db.session import _session_factory
from app.models import ScanJob, ScanReport, Target
from app.models.scan import ACTIVE_STATUSES, TERMINAL_STATUSES
from app.reports.pdf import mark_pending
from app.reports.scan_report import render_scan_report
from app.services.audit import audit
from app.services.scan_requests import ScanRequestError, start_scan
from app.services.visibility import restrict, target_clause
from app.worker import dispatch, progress

log = logging.getLogger(__name__)
router = APIRouter(prefix="/scans", tags=["scans"])
ws_router = APIRouter(tags=["scans"])  # WebSocket은 HTTPBearer를 쓸 수 없어 별도 라우터에서 직접 인증


def _not_found() -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, {"code": "not_found", "message": "scan not found"})


def _visible_job(db, principal: Principal, scan_id: int, *, for_update: bool = False) -> ScanJob:
    """팀 스코프 밖 대상의 스캔은 404 (D-052)."""
    q = select(ScanJob).outerjoin(Target, Target.id == ScanJob.target_id).where(ScanJob.id == scan_id)
    q = restrict(q, target_clause(principal, Target.value))
    job = db.scalar(q.with_for_update(of=ScanJob) if for_update else q)
    if job is None:
        raise _not_found()
    return job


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
def create_scan(body: ScanIn, db: DB, redis: RedisDep, settings: AppSettings, principal: Operator, ip: ClientIP) -> ScanOut:
    target = db.scalar(restrict(select(Target).where(Target.id == body.target_id), target_clause(principal, Target.value)))
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, {"code": "not_found", "message": "target not found"})
    try:
        job = start_scan(db, redis, target, body.profile, actor=principal.subject, settings=settings, client_ip=ip)
    except ScanRequestError as e:
        raise HTTPException(e.status, e.as_detail()) from e
    return to_out(job, redis)


@router.get("", response_model=Page[ScanOut])
def list_scans(
    db: DB,
    redis: RedisDep,
    principal: Viewer,
    target_id: int | None = None,
    status_: str | None = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    q = restrict(select(ScanJob).outerjoin(Target, Target.id == ScanJob.target_id), target_clause(principal, Target.value))
    if target_id is not None:
        q = q.where(ScanJob.target_id == target_id)
    if status_:
        q = q.where(ScanJob.status == status_)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    jobs = db.scalars(q.order_by(ScanJob.id.desc()).limit(limit).offset(offset)).all()
    return {"items": [to_out(j, redis) for j in jobs], "total": total, "limit": limit, "offset": offset}


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, db: DB, redis: RedisDep, principal: Viewer) -> ScanOut:
    job = _visible_job(db, principal, scan_id)
    return to_out(job, redis)


@router.post("/{scan_id}/cancel", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
def cancel_scan(scan_id: int, db: DB, redis: RedisDep, principal: Operator, ip: ClientIP) -> ScanOut:
    job = _visible_job(db, principal, scan_id, for_update=True)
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
WS_REQUIRED_ROLE = "viewer"  # tests/test_permissions.py가 WebSocket 라우트의 권한 선언으로 읽는다


def _authorize_ws(token: str | None, scan_id: int, client_ip: str | None) -> bool:
    """HTTP와 같은 authenticate_token + viewer 이상 + 팀 스코프 확인."""
    with _session_factory()() as db:
        principal = authenticate_token(token, get_settings(), db, client_ip)
        if principal is None or not principal.active or not principal.has_role(WS_REQUIRED_ROLE):
            return False
        try:
            _visible_job(db, principal, scan_id)
        except HTTPException:
            return False
        return True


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
    ip = websocket.client.host if websocket.client else None
    if not await run_in_threadpool(_authorize_ws, token, scan_id, _valid_ip(ip)):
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


# ── 스캔 요약 리포트 (HTML 즉시 렌더링, PDF는 worker가 생성) ──
class ReportStatus(BaseModel):
    status: Literal["none", "pending", "ready", "failed"]
    error: str | None = None
    generated_at: datetime | None = None
    size: int | None = None


def _terminal_job(db, principal: Principal, scan_id: int) -> ScanJob:
    job = _visible_job(db, principal, scan_id)
    if job.status not in TERMINAL_STATUSES:
        raise HTTPException(
            status.HTTP_409_CONFLICT, {"code": "scan_not_finished", "message": "스캔이 끝난 뒤에 리포트를 만들 수 있습니다."}
        )
    return job


@router.get("/{scan_id}/report.html", response_class=HTMLResponse, responses={200: {"content": {"text/html": {}}}})
def report_html(scan_id: int, db: DB, settings: AppSettings, principal: Viewer) -> HTMLResponse:
    job = _terminal_job(db, principal, scan_id)
    # 스캔 결과(외부 서버가 준 제목·배너)를 담으므로, 이스케이프에 더해 스크립트 실행을 원천 차단한다
    csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox"
    return HTMLResponse(render_scan_report(db, job, settings), headers={"Cache-Control": "no-store", "Content-Security-Policy": csp})


@router.get("/{scan_id}/report", response_model=ReportStatus)
def report_status(scan_id: int, db: DB, principal: Viewer) -> ReportStatus:
    _visible_job(db, principal, scan_id)
    r = db.get(ScanReport, scan_id)
    if r is None:
        return ReportStatus(status="none")
    return ReportStatus(status=r.status, error=r.error, generated_at=r.generated_at, size=len(r.pdf) if r.pdf else None)


@router.get("/{scan_id}/report.pdf", response_class=Response, responses={200: {"content": {"application/pdf": {}}}})
def report_pdf(scan_id: int, db: DB, principal: Viewer) -> Response:
    _visible_job(db, principal, scan_id)
    r = db.get(ScanReport, scan_id)
    if r is None or r.status != "ready" or not r.pdf:
        code = "report_failed" if r is not None and r.status == "failed" else "report_not_ready"
        raise HTTPException(status.HTTP_404_NOT_FOUND, {"code": code, "message": "PDF 리포트가 아직 없습니다. 다시 만들기를 요청하세요."})
    return Response(r.pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="asm-scan-{scan_id}-report.pdf"', "Cache-Control": "no-store"})  # fmt: skip


@router.post("/{scan_id}/report", response_model=ReportStatus, status_code=status.HTTP_202_ACCEPTED)
def regenerate_report(scan_id: int, db: DB, principal: Operator, ip: ClientIP) -> ReportStatus:
    _terminal_job(db, principal, scan_id)
    mark_pending(db, scan_id)
    audit(db, actor=principal.subject, action="report.generate", object_type="scan_job", object_id=scan_id, client_ip=ip)
    db.commit()
    try:
        dispatch.enqueue_report(scan_id)
    except Exception as e:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, {"code": "queue_unavailable", "message": "작업 큐에 연결할 수 없습니다."}
        ) from e
    return ReportStatus(status="pending")
