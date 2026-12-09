"""정기 스캔용 5필드 cron (분 시 일 월 요일). 파서는 Celery의 crontab_parser를 쓴다 (새 의존성 없음).

- 요일: 0=일요일 ... 6=토요일, sun~sat 이름 허용 (7은 허용하지 않음)
- 일(dom)과 요일(dow)이 둘 다 제한되면 표준 cron처럼 OR, 하나만 제한되면 그 조건만 적용
- 시각은 설정의 SCHEDULE_TIMEZONE 기준으로 해석하고, 계산 결과는 UTC로 돌려준다
- 너무 잦은 스캔을 막기 위해 연속 실행 간격이 MIN_INTERVAL보다 짧은 식은 거부한다
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from celery.schedules import crontab_parser

MIN_INTERVAL = timedelta(hours=1)
_SEARCH_DAYS = 366 * 5  # 2월 29일 같은 드문 식도 찾는다


class CronError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


@dataclass(frozen=True)
class Cron:
    expr: str
    minutes: tuple[int, ...]
    hours: tuple[int, ...]
    dom: frozenset[int]
    months: frozenset[int]
    dow: frozenset[int]  # 0=일
    dom_any: bool
    dow_any: bool

    def day_matches(self, d: datetime) -> bool:
        if d.month not in self.months:
            return False
        dom_ok = d.day in self.dom
        dow_ok = (d.isoweekday() % 7) in self.dow
        if not self.dom_any and not self.dow_any:
            return dom_ok or dow_ok
        return dom_ok and dow_ok


def parse(expr: str) -> Cron:
    parts = expr.split()
    if len(parts) != 5:
        raise CronError("invalid_cron", "cron은 '분 시 일 월 요일' 5개 필드여야 합니다 (예: 0 3 * * *).")
    try:
        minutes = crontab_parser(60).parse(parts[0])
        hours = crontab_parser(24).parse(parts[1])
        dom = crontab_parser(31, 1).parse(parts[2])
        months = crontab_parser(12, 1).parse(parts[3])
        dow = crontab_parser(7).parse(parts[4])
    except Exception as e:  # Celery는 ValueError 계열을 던진다
        raise CronError("invalid_cron", f"cron 식을 해석할 수 없습니다: {e}") from e
    if not (minutes and hours and dom and months and dow):
        raise CronError("invalid_cron", "cron 식에 빈 필드가 있습니다.")
    return Cron(" ".join(parts), tuple(sorted(minutes)), tuple(sorted(hours)), frozenset(dom), frozenset(months),
                frozenset(dow), parts[2] == "*", parts[4] == "*")  # fmt: skip


def next_runs(expr: str | Cron, after: datetime, tz: str = "UTC", count: int = 1) -> list[datetime]:
    """after 이후(초과) 실행 시각 count개 (UTC)."""
    cron = parse(expr) if isinstance(expr, str) else expr
    zone = ZoneInfo(tz)
    local = after.astimezone(zone).replace(second=0, microsecond=0) + timedelta(minutes=1)
    out: list[datetime] = []
    day = local.replace(hour=0, minute=0)
    for _ in range(_SEARCH_DAYS):
        if cron.day_matches(day):
            for h in cron.hours:
                for m in cron.minutes:
                    cand = day.replace(hour=h, minute=m)
                    if cand >= local:
                        out.append(cand.astimezone(UTC))
                        if len(out) == count:
                            return out
        day = (day + timedelta(days=1)).replace(hour=0, minute=0)
    if not out:
        raise CronError("invalid_cron", "이 cron 식은 실행 시각이 없습니다 (예: 2월 30일).")
    return out


def validate(expr: str, tz: str = "UTC", now: datetime | None = None) -> Cron:
    """형식 + 최소 간격 검사. 앞으로 실행될 시각 사이 간격이 MIN_INTERVAL보다 짧으면 거부."""
    cron = parse(expr)
    if len(cron.hours) * len(cron.minutes) > 24:
        raise CronError("schedule_too_frequent", "정기 스캔은 1시간에 한 번보다 자주 실행할 수 없습니다.")
    runs = next_runs(cron, now or datetime.now(UTC), tz, count=50)
    if any(b - a < MIN_INTERVAL for a, b in zip(runs, runs[1:], strict=False)):
        raise CronError("schedule_too_frequent", "정기 스캔은 1시간에 한 번보다 자주 실행할 수 없습니다.")
    return cron
