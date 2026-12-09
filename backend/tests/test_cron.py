from datetime import UTC, datetime

import pytest

from app.core.cron import CronError, next_runs, validate

T0 = datetime(2026, 12, 9, 4, 30, tzinfo=UTC)  # 수요일, 서울 13:30


def test_daily_in_timezone():
    runs = next_runs("0 3 * * *", T0, "Asia/Seoul", count=2)
    assert runs == [datetime(2026, 12, 9, 18, 0, tzinfo=UTC), datetime(2026, 12, 10, 18, 0, tzinfo=UTC)]  # 서울 03:00


def test_strictly_after():
    assert next_runs("30 4 * * *", T0)[0] == datetime(2026, 12, 10, 4, 30, tzinfo=UTC)


def test_weekdays_and_names():
    runs = next_runs("0 9 * * mon-fri", datetime(2026, 12, 11, 12, tzinfo=UTC), count=2)  # 금요일 이후
    assert [r.strftime("%a") for r in runs] == ["Mon", "Tue"]
    assert next_runs("0 0 * * 0", T0)[0].strftime("%a") == "Sun"


def test_dom_or_dow_when_both_restricted():
    runs = next_runs("0 0 1 * fri", T0, count=3)
    assert [r.day for r in runs] == [11, 18, 25]  # 금요일들 (1일보다 먼저)
    assert next_runs("0 0 1 * *", T0)[0] == datetime(2027, 1, 1, tzinfo=UTC)


def test_leap_day():
    assert next_runs("0 0 29 2 *", T0)[0] == datetime(2028, 2, 29, tzinfo=UTC)


@pytest.mark.parametrize("expr", ["", "* * * *", "61 * * * *", "0 3 * * 7", "a b c d e", "0 0 30 2 *"])
def test_invalid(expr):
    with pytest.raises(CronError) as e:
        validate(expr, now=T0)
    assert e.value.code == "invalid_cron"


@pytest.mark.parametrize("expr", ["* * * * *", "*/30 * * * *", "0,30 9 * * *", "0 * * * */1"])
def test_too_frequent(expr):
    if expr == "0 * * * */1":
        assert validate(expr, now=T0)  # 매시 정각 = 정확히 1시간 간격은 허용
        return
    with pytest.raises(CronError) as e:
        validate(expr, now=T0)
    assert e.value.code == "schedule_too_frequent"


def test_allowed():
    for expr in ("0 3 * * *", "15 */6 * * *", "0 2 * * sun", "0 * * * *"):
        validate(expr, now=T0)
