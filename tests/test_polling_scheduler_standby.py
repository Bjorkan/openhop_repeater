from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from repeater.polling.analyzer import Policy
from repeater.polling.capacity import Capacity
from repeater.polling.scheduler import Scheduler

A = "ab" * 32
NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)


def test_standby_waits_rank_grace_and_latest_reading():
    s = Scheduler(Capacity((A,)))
    policy = Policy.parse({"reading_format": "telemetry"})
    owner = {"role": "standby", "standby_rank": 2}
    def choose(t, age=0):
        return s.choose(monotonic=t, utc_now=NOW + timedelta(seconds=t),
                        neighbors={A: 1}, owners={A: owner}, owners_age=age,
                        policy=policy, coordinated=True)
    assert choose(0) is None
    assert choose(7199) is None
    assert choose(7200, age=901) is None
    owner["latest_ts"] = (NOW + timedelta(seconds=7100)).isoformat()
    assert choose(7200) is None
    assert choose(14300) == A


def test_daily_backoff_for_zero_voltage():
    s = Scheduler(Capacity((A,)))
    args = dict(utc_now=NOW, neighbors={A: 1}, owners={}, owners_age=0,
                policy=Policy(), coordinated=False)
    assert s.choose(monotonic=0, **args) == A
    s.finish(result=SimpleNamespace(state="ok", measurement={"battery_mv": 0, "reply_hops": 0}),
             monotonic=0)
    assert s.choose(monotonic=3600, **args) is None
    assert s.choose(monotonic=86400, **args) == A
