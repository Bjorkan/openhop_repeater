from datetime import datetime, timezone
import os

import pytest

from repeater.polling.analyzer import AnalyzerClient, Policy
from repeater.polling.capacity import Capacity
from repeater.polling.identity import load_polling_identity
from repeater.polling.scheduler import Scheduler

A, B = "aa" * 32, "bb" * 32
NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)


def test_persistent_identity(tmp_path):
    path = tmp_path / "poll.key"
    first = load_polling_identity(path)
    assert path.stat().st_mode & 0o777 == 0o600
    assert load_polling_identity(path).get_public_key() == first.get_public_key()
    with pytest.raises(ValueError):
        load_polling_identity(path, [first.get_public_key()[0]])
    os.chmod(path, 0o644)
    with pytest.raises(ValueError):
        load_polling_identity(path)


def test_policy_and_https_guard():
    with pytest.raises(ValueError):
        AnalyzerClient("http://example.org", A)
    with pytest.raises(ValueError):
        Policy.parse({"reading_format": "encrypted"})
    p = Policy.parse({"reading_format": "telemetry", "excluded_nodes": [A]})
    assert not p.permits(A, NOW)
    assert p.permits(B, NOW)
    assert not Policy.parse({"reading_format": "telemetry", "paused": True}).permits(B, NOW)


def test_scheduler_direct_only_and_admin_stop():
    s = Scheduler(Capacity((A,), 2, True))
    kwargs = dict(
        utc_now=NOW, neighbors={A: 1, B: 1},
        owners={B: {"requested": True, "role": "polling"}}, owners_age=0,
        policy=Policy.parse({"reading_format": "telemetry"}), coordinated=True,
    )
    assert s.choose(monotonic=0, **kwargs) == A
    assert s.choose(monotonic=61, **kwargs) is None
    s.finish(admin=True)
    assert s.choose(monotonic=59, **kwargs) is None
    assert s.choose(monotonic=60, **kwargs) == B
    s.finish()
    assert s.choose(monotonic=7200, **dict(kwargs, owners_age=901)) is None
    assert s.choose(monotonic=7200, **dict(kwargs, neighbors={A: 1, B: 86400})) is None
    assert s.choose(monotonic=7200, **kwargs) == B
