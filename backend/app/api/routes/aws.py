"""AWS 계정 연동 API (Phase 4, docs/DECISIONS.md D-041 ~ D-047).

API 컨테이너에는 AWS 자격 증명이 없다. 연결 확인·수집·Prowler는 모두 worker에서 실행한다.
"""

from typing import Any, Literal

from celery.exceptions import TimeoutError as CeleryTimeout
from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from app.api.deps import DB, AppSettings, ClientIP
from app.api.schemas import (
    AwsAccountIn,
    AwsAccountOut,
    AwsAccountPatch,
    AwsJobOut,
    AwsResourceOut,
    AwsScheduleIn,
    AwsVerifyOut,
    Page,
)
from app.aws.jobs import AwsJobError, start_job
from app.aws.session import AwsInputError, validate_account
from app.aws.store import release_account, sync_auto_register
from app.core.cron import CronError
from app.core.cron import validate as validate_cron
from app.core.security import CurrentPrincipal
from app.models import AwsAccount, AwsJob, AwsResource, AwsResourceIp
from app.services.audit import audit
from app.worker.scheduler import compute_next_run

router = APIRouter(prefix="/aws", tags=["aws"])


def _err(code: int, key: str, message: str) -> HTTPException:
    return HTTPException(code, {"code": key, "message": message})


def _not_found(what: str) -> HTTPException:
    return _err(status.HTTP_404_NOT_FOUND, "not_found", f"{what} not found")


def mask_external_id(value: str) -> str:
    return f"{value[:2]}{'*' * 6} ({len(value)}자)"


def _get_account(db, account_pk: int, *, lock: bool = False) -> AwsAccount:
    account = db.get(AwsAccount, account_pk, with_for_update=lock)
    if account is None:
        raise _not_found("aws account")
    return account


def _account_out(db, a: AwsAccount) -> dict[str, Any]:
    counts = dict(db.execute(select(AwsResource.resource_type, func.count(AwsResource.id))
                             .where(AwsResource.account_pk == a.id, AwsResource.active)
                             .group_by(AwsResource.resource_type)).all())  # fmt: skip

    def last(kind: str) -> AwsJob | None:
        return db.scalar(select(AwsJob).where(AwsJob.account_pk == a.id, AwsJob.kind == kind).order_by(AwsJob.id.desc()).limit(1))

    return {
        **{k: getattr(a, k) for k in ("id", "account_id", "name", "role_arn", "regions", "auto_register", "prowler_enabled",
                                      "schedule_enabled", "schedule_cron", "next_run_at", "verified_at", "last_collected_at",
                                      "created_by", "created_at")},
        "external_id_hint": mask_external_id(a.external_id),
        "resource_counts": dict(sorted(counts.items())),
        "last_collect": last("collect"),
        "last_prowler": last("prowler"),
    }  # fmt: skip


def _validate(account_id: str, role_arn: str, external_id: str, regions: list[str]):
    try:
        return validate_account(account_id, role_arn, external_id, regions)
    except AwsInputError as e:
        raise _err(status.HTTP_422_UNPROCESSABLE_ENTITY, f"invalid_{e.field}", e.message) from e


# ── 계정 ──
@router.post("/accounts", response_model=AwsAccountOut, status_code=status.HTTP_201_CREATED)
def create_account(body: AwsAccountIn, db: DB, principal: CurrentPrincipal, ip: ClientIP) -> dict:
    v = _validate(body.account_id, body.role_arn, body.external_id, body.regions)
    if db.scalar(select(AwsAccount.id).where(AwsAccount.account_id == v.account_id)):
        raise _err(status.HTTP_409_CONFLICT, "duplicate", f"계정 {v.account_id}은(는) 이미 등록되어 있습니다.")
    a = AwsAccount(account_id=v.account_id, name=body.name, role_arn=v.role_arn, external_id=v.external_id, regions=v.regions,
                   auto_register=body.auto_register, prowler_enabled=body.prowler_enabled, created_by=principal.subject)  # fmt: skip
    db.add(a)
    db.flush()
    audit(db, actor=principal.subject, action="aws.account.create", object_type="aws_account", object_id=a.id,
          detail={"account_id": a.account_id, "role_arn": a.role_arn, "regions": a.regions,
                  "auto_register": a.auto_register, "prowler_enabled": a.prowler_enabled}, client_ip=ip)  # fmt: skip
    db.commit()
    db.refresh(a)
    return _account_out(db, a)


@router.get("/accounts", response_model=Page[AwsAccountOut])
def list_accounts(db: DB, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    total = db.scalar(select(func.count(AwsAccount.id)))
    rows = db.scalars(select(AwsAccount).order_by(AwsAccount.id).limit(limit).offset(offset)).all()
    return {"items": [_account_out(db, a) for a in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/accounts/{account_pk}", response_model=AwsAccountOut)
def get_account(account_pk: int, db: DB) -> dict:
    return _account_out(db, _get_account(db, account_pk))


@router.patch("/accounts/{account_pk}", response_model=AwsAccountOut)
def update_account(account_pk: int, body: AwsAccountPatch, db: DB, settings: AppSettings, principal: CurrentPrincipal,
                   ip: ClientIP) -> dict:  # fmt: skip
    a = _get_account(db, account_pk, lock=True)
    changes = body.model_dump(exclude_unset=True)
    for key in ("role_arn", "external_id", "regions", "auto_register", "prowler_enabled"):
        if key in changes and changes[key] is None:
            raise _err(status.HTTP_422_UNPROCESSABLE_ENTITY, f"invalid_{key}", f"{key}는 null일 수 없습니다.")
    v = _validate(a.account_id, changes.get("role_arn", a.role_arn), changes.get("external_id", a.external_id),
                  changes.get("regions", a.regions))  # fmt: skip
    before = {k: getattr(a, k) for k in changes if k != "external_id"}
    if "name" in changes:
        a.name = changes["name"]
    if v.role_arn != a.role_arn or v.external_id != a.external_id:
        a.verified_at = None  # 역할이 바뀌면 다시 확인해야 한다
    a.role_arn, a.external_id, a.regions = v.role_arn, v.external_id, v.regions
    for key in ("auto_register", "prowler_enabled"):
        if key in changes:
            setattr(a, key, changes[key])
    detail: dict[str, Any] = {"from": before, "to": {k: getattr(a, k) for k in changes if k != "external_id"}}
    if "external_id" in changes:
        detail["external_id_changed"] = True  # 값 자체는 감사 로그에도 남기지 않는다
    if "auto_register" in changes and changes["auto_register"] != before.get("auto_register"):
        # 끄면 자동 스코프를 즉시 해제, 켜면 이미 수집된 전용 IP를 바로 등록
        detail["auto_register_sync"] = sync_auto_register(db, a, set(), settings)
    audit(db, actor=principal.subject, action="aws.account.update", object_type="aws_account", object_id=a.id, detail=detail,
          client_ip=ip)  # fmt: skip
    db.commit()
    db.refresh(a)
    return _account_out(db, a)


@router.delete("/accounts/{account_pk}", status_code=status.HTTP_204_NO_CONTENT)
def delete_account(account_pk: int, db: DB, principal: CurrentPrincipal, ip: ClientIP) -> Response:
    a = _get_account(db, account_pk, lock=True)
    active = db.scalar(select(AwsJob.id).where(AwsJob.account_pk == a.id, AwsJob.status.in_(("queued", "running"))))
    if active:
        raise _err(status.HTTP_409_CONFLICT, "aws_job_active", f"진행 중인 작업(#{active})이 끝난 뒤 삭제하세요.")
    removed = release_account(db, a, principal.subject)
    audit(db, actor=principal.subject, action="aws.account.delete", object_type="aws_account", object_id=a.id,
          detail={"account_id": a.account_id, "scope_released": removed}, client_ip=ip)  # fmt: skip
    db.delete(a)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/accounts/{account_pk}/verify", response_model=AwsVerifyOut)
def verify_account(account_pk: int, db: DB, principal: CurrentPrincipal, ip: ClientIP) -> dict:
    """worker가 AssumeRole → GetCallerIdentity를 해 보고 결과를 돌려준다 (최대 45초 대기)."""
    from app.worker import dispatch

    a = _get_account(db, account_pk)
    try:
        result = dispatch.verify_aws_account(a.id)
    except CeleryTimeout as e:
        raise _err(status.HTTP_504_GATEWAY_TIMEOUT, "verify_timeout", "worker가 제시간에 응답하지 않았습니다.") from e
    except Exception as e:  # noqa: BLE001
        raise _err(status.HTTP_503_SERVICE_UNAVAILABLE, "queue_unavailable", "작업 큐에 연결할 수 없습니다.") from e
    audit(db, actor=principal.subject, action="aws.account.verify", object_type="aws_account", object_id=a.id,
          detail={"ok": bool(result.get("ok")), "error": result.get("error")}, client_ip=ip)  # fmt: skip
    db.commit()
    return result


def _start(db, account_pk: int, kind: str, principal, ip) -> AwsJob:
    a = _get_account(db, account_pk)
    try:
        return start_job(db, a, kind, actor=principal.subject, client_ip=ip)
    except AwsJobError as e:
        raise HTTPException(e.status, e.as_detail()) from e


@router.post("/accounts/{account_pk}/collect", response_model=AwsJobOut, status_code=status.HTTP_202_ACCEPTED)
def collect(account_pk: int, db: DB, principal: CurrentPrincipal, ip: ClientIP) -> AwsJob:
    return _start(db, account_pk, "collect", principal, ip)


@router.post("/accounts/{account_pk}/prowler", response_model=AwsJobOut, status_code=status.HTTP_202_ACCEPTED)
def prowler(account_pk: int, db: DB, principal: CurrentPrincipal, ip: ClientIP) -> AwsJob:
    return _start(db, account_pk, "prowler", principal, ip)


@router.put("/accounts/{account_pk}/schedule", response_model=AwsAccountOut)
def set_schedule(account_pk: int, body: AwsScheduleIn, db: DB, settings: AppSettings, principal: CurrentPrincipal,
                 ip: ClientIP) -> dict:  # fmt: skip
    """정기 수집. Prowler가 켜진 계정은 같은 시각에 Prowler도 실행한다. cron은 SCHEDULE_TIMEZONE 기준."""
    a = _get_account(db, account_pk, lock=True)
    cron = (body.cron or "").strip() or None
    if body.enabled and not cron:
        raise _err(status.HTTP_422_UNPROCESSABLE_ENTITY, "cron_required", "정기 수집을 켜려면 cron이 필요합니다.")
    if cron:
        try:
            cron = validate_cron(cron, settings.schedule_timezone).expr
        except CronError as e:
            raise _err(status.HTTP_422_UNPROCESSABLE_ENTITY, e.code, e.message) from e
    before = {"enabled": a.schedule_enabled, "cron": a.schedule_cron}
    a.schedule_enabled, a.schedule_cron = body.enabled, cron
    a.next_run_at = compute_next_run(cron, settings) if body.enabled and cron else None
    audit(db, actor=principal.subject, action="aws.account.schedule", object_type="aws_account", object_id=a.id,
          detail={"from": before, "to": {"enabled": body.enabled, "cron": cron}}, client_ip=ip)  # fmt: skip
    db.commit()
    db.refresh(a)
    return _account_out(db, a)


# ── 작업 ──
@router.get("/jobs", response_model=Page[AwsJobOut])
def list_jobs(
    db: DB,
    account_pk: int | None = None,
    kind: Literal["collect", "prowler"] | None = None,
    limit: int = Query(20, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict:
    q = select(AwsJob)
    if account_pk is not None:
        q = q.where(AwsJob.account_pk == account_pk)
    if kind:
        q = q.where(AwsJob.kind == kind)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    items = db.scalars(q.order_by(AwsJob.id.desc()).limit(limit).offset(offset)).all()
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/jobs/{job_id}", response_model=AwsJobOut)
def get_job(job_id: int, db: DB) -> AwsJob:
    job = db.get(AwsJob, job_id)
    if job is None:
        raise _not_found("aws job")
    return job


# ── 리소스 ──
@router.get("/resources", response_model=Page[AwsResourceOut])
def list_resources(
    db: DB,
    account_pk: int | None = None,
    resource_type: list[str] = Query(default=[]),
    region: str | None = Query(None, max_length=32),
    public: bool | None = None,
    include_inactive: bool = False,
    q: str | None = Query(None, max_length=200, description="이름·ARN 부분 일치"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    stmt = select(AwsResource, AwsAccount.account_id).join(AwsAccount)
    if account_pk is not None:
        stmt = stmt.where(AwsResource.account_pk == account_pk)
    if resource_type:
        stmt = stmt.where(AwsResource.resource_type.in_(resource_type))
    if region:
        stmt = stmt.where(AwsResource.region == region)
    if public is not None:
        stmt = stmt.where(AwsResource.public.is_(public))
    if not include_inactive:
        stmt = stmt.where(AwsResource.active)
    if q:
        like = f"%{q.replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(AwsResource.name.ilike(like, escape="\\") | AwsResource.arn.ilike(like, escape="\\"))
    total = db.scalar(select(func.count()).select_from(stmt.with_only_columns(AwsResource.id).subquery()))
    rows = db.execute(stmt.options(selectinload(AwsResource.ips))
                      .order_by(AwsResource.resource_type, AwsResource.region, AwsResource.name, AwsResource.id)
                      .limit(limit).offset(offset)).all()  # fmt: skip
    items = [_resource_out(r, acct) for r, acct in rows]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def _resource_out(r: AwsResource, account_id: str) -> dict[str, Any]:
    cols = ("id", "account_pk", "arn", "resource_type", "region", "name", "tags", "security_groups", "public", "active", "details",
            "first_seen", "last_seen")  # fmt: skip
    ips: list[AwsResourceIp] = sorted(r.ips, key=lambda i: str(i.ip))
    return {**{c: getattr(r, c) for c in cols}, "account_id": account_id, "ips": [{"ip": str(i.ip), "kind": i.kind} for i in ips]}
