"""스캔 진행률과 취소 플래그 (Redis). API와 Worker가 공유한다."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from redis import Redis

from app.core.config import get_settings

PIPELINE_STAGES = ("scope", "naabu", "nmap", "httpx", "tlsx", "nuclei", "rules", "persist")
_TTL_S = 7 * 24 * 3600


@lru_cache
def get_redis() -> Redis:
    return Redis.from_url(get_settings().redis_url, decode_responses=True, socket_timeout=5)


def _key(job_id: int) -> str:
    return f"asm:scan:{job_id}:progress"


def _cancel_key(job_id: int) -> str:
    return f"asm:scan:{job_id}:cancel"


def initial_progress(status: str = "queued") -> dict[str, Any]:
    return {
        "status": status,
        "current_stage": None,
        "percent": 0,
        "stages": {s: {"status": "pending"} for s in PIPELINE_STAGES},
        "updated_at": datetime.now(UTC).isoformat(),
    }


class ProgressTracker:
    def __init__(self, redis: Redis, job_id: int):
        self.redis = redis
        self.job_id = job_id
        self.state = initial_progress("running")

    def _save(self) -> None:
        self.state["updated_at"] = datetime.now(UTC).isoformat()
        done = sum(1 for s in self.state["stages"].values() if s["status"] in ("done", "skipped", "failed"))
        self.state["percent"] = int(done * 100 / len(PIPELINE_STAGES))
        self.redis.set(_key(self.job_id), json.dumps(self.state), ex=_TTL_S)

    def stage(self, name: str, status: str, **extra: Any) -> None:
        entry = self.state["stages"].setdefault(name, {})
        entry.update({"status": status, **extra})
        if status == "running":
            self.state["current_stage"] = name
        self._save()

    def finish(self, status: str) -> dict[str, Any]:
        self.state["status"] = status
        self.state["current_stage"] = None
        for entry in self.state["stages"].values():
            if entry["status"] in ("pending", "running"):
                entry["status"] = "skipped" if status != "cancelled" else "cancelled"
        self._save()
        self.state["percent"] = 100 if status in ("succeeded", "partial") else self.state["percent"]
        self.redis.set(_key(self.job_id), json.dumps(self.state), ex=_TTL_S)
        return self.state


def read_progress(redis: Redis, job_id: int) -> dict[str, Any] | None:
    raw = redis.get(_key(job_id))
    return json.loads(raw) if raw else None


def write_progress(redis: Redis, job_id: int, state: dict[str, Any]) -> None:
    redis.set(_key(job_id), json.dumps(state), ex=_TTL_S)


# ── 생존 신호: 워커가 죽으면 running 잡이 영원히 남는 문제를 막는다 (reaper가 사용) ──
HEARTBEAT_TTL_S = 90


def _alive_key(job_id: int) -> str:
    return f"asm:scan:{job_id}:alive"


def heartbeat(redis: Redis, job_id: int) -> None:
    redis.set(_alive_key(job_id), "1", ex=HEARTBEAT_TTL_S)


def is_alive(redis: Redis, job_id: int) -> bool:
    return bool(redis.exists(_alive_key(job_id)))


class CancelCheck:
    """파이프라인/도구 실행 루프가 약 1초마다 호출한다. 취소 여부를 돌려주면서 생존 신호를 갱신한다."""

    def __init__(self, redis: Redis, job_id: int, beat_every_s: float = 15.0, clock=time.monotonic):
        self.redis, self.job_id, self.every, self.clock = redis, job_id, beat_every_s, clock
        self._last = float("-inf")

    def __call__(self) -> bool:
        now = self.clock()
        if now - self._last >= self.every:
            heartbeat(self.redis, self.job_id)
            self._last = now
        return is_cancel_requested(self.redis, self.job_id)


def request_cancel(redis: Redis, job_id: int) -> None:
    redis.set(_cancel_key(job_id), "1", ex=_TTL_S)


def is_cancel_requested(redis: Redis, job_id: int) -> bool:
    return bool(redis.exists(_cancel_key(job_id)))
