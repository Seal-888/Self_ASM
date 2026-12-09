from app.core.risk import EXPOSURE_CAP, host_score


def test_examples_documented_in_decisions():
    assert host_score([], []) == 0
    assert host_score([], [443]) == 2  # 웹 포트 하나
    assert host_score([], [6379]) == 22  # 민감 포트 하나
    assert host_score(["critical"], [6379]) == 71
    assert host_score(["medium", "low", "low"], [80, 443]) == 33
    assert host_score(["low"], [8080]) == 10
    assert host_score([], [80, 443]) == 5
    assert host_score(["high"], [22]) == 50  # 44 → High 바닥값
    assert host_score(["low"] * 6, []) == 36  # 알려진 한계: Medium 하나(25)보다 높다
    assert host_score(["medium"], []) == 25
    assert host_score(["critical"] * 2 + ["high"] * 2, [3306, 6379, 22]) == 97


def test_severity_floor_prevents_inversion():
    many_lows = host_score(["low"] * 15, [80])
    one_critical = host_score(["critical"], [])
    assert one_critical >= 70 and one_critical > host_score(["high"], [])
    assert many_lows < 100 and host_score(["high"], []) >= 50


def test_bounds_and_exposure_cap():
    assert host_score(["critical"] * 50, list(range(1, 200))) == 100
    assert host_score([], list(range(1000, 1100))) == host_score([], [1] * 10)  # 노출 가중치 상한
    assert EXPOSURE_CAP == 30


def test_info_findings_do_not_raise_score():
    assert host_score(["info"] * 10, []) == 0
