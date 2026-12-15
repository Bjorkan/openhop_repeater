from datetime import datetime, timezone

from repeater.polling.analyzer import Policy
from repeater.polling.capacity import Capacity
from repeater.polling.scheduler import Scheduler

A, B = "aa" * 32, "bb" * 32


def test_local_owner_can_continue_but_requested_seat_holds_offline():
    scheduler = Scheduler(Capacity((A,), 2, True))
    kwargs = dict(
        monotonic=0, utc_now=datetime.now(timezone.utc), neighbors={A: 1, B: 1},
        owners={A: {"role": "polling"}, B: {"role": "polling", "requested": True}},
        owners_age=1000, policy=Policy.parse({"reading_format": "telemetry"}),
        coordinated=True, held_assignments=(B,),
    )
    assert scheduler.choose(**kwargs) == A
    scheduler.finish()
    assert scheduler.choose(**dict(kwargs, monotonic=61)) is None
    assert scheduler.choose(**dict(kwargs, monotonic=3600, policy=Policy())) is None


def test_standby_never_fails_over_without_recent_owners():
    scheduler = Scheduler(Capacity((A,)))
    args = dict(utc_now=datetime.now(timezone.utc), neighbors={A: 1},
                owners={A: {"role": "standby"}}, owners_age=1000,
                policy=Policy.parse({"reading_format": "telemetry"}), coordinated=True)
    assert scheduler.choose(monotonic=0, **args) is None
    assert scheduler.choose(monotonic=100000, **args) is None
