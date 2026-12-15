"""Check actual wire JSON against the independently maintained firmware verifier."""
import copy
import importlib.util
import json
import os
from datetime import datetime, timezone

import pytest
from openhop_core.protocol import LocalIdentity
from repeater.polling.capacity import Capacity
from repeater.polling.messages import build_claim, build_pollkey, build_reading


@pytest.fixture
def verifier():
    path = os.environ.get("POLLING_REFERENCE_VERIFIER")
    if not path:
        pytest.skip("Set POLLING_REFERENCE_VERIFIER to the pinned MeshCore verifier")
    spec = importlib.util.spec_from_file_location("polling_reference_verifier", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_reference_wire_signatures(verifier):
    now = datetime.now(timezone.utc)
    node, poll = LocalIdentity(), LocalIdentity()
    a, b = "aa" * 32, "bb" * 32
    common = dict(origin="test", timestamp=now)
    binding = build_pollkey(node, poll, **common)
    claim = build_claim(node, poll, **common, analyzer_host="example.org",
                        capacity=Capacity((a,), 3, True), assigned=(b,), community=True,
                        interval_minutes=60, target_states={b: {"state": "ok",
                        "access": "read_only", "key": "password"}})
    reading = build_reading(node, poll, **common, sampled_at=now, target=b,
                            method="telemetry", requested=True, access="read_only",
                            key="password", measurement={"battery_mv": 4200, "snr": -1.2,
                            "temperature_c": -0.5, "tag": 1, "reply_hops": 0,
                            "lpp": "017401a4"})
    status = build_reading(node, poll, **common, sampled_at=now, target=a,
                           method="status", requested=False, access="guest", key="own",
                           measurement={"battery_mv": 4200, "stats": {"last_snr": 1.25,
                           "uptime_secs": 60}})
    for msg, verify in ((binding, verifier.verify_pollkey), (claim, verifier.verify_claim),
                        (reading, verifier.verify_reading), (status, verifier.verify_reading)):
        parsed = verifier.load_message(json.dumps(msg))
        assert verify(parsed, now=now) is None
        modified = copy.deepcopy(msg)
        modified["origin_id"] = "ee" * 32
        assert verify(modified, now=now) is not None
    modified = copy.deepcopy(claim)
    modified["request_slots"] = 2
    assert verifier.verify_claim(modified, now=now) is not None
    modified = copy.deepcopy(reading)
    modified["readings"][0]["battery_mv"] += 1
    assert verifier.verify_reading(modified, now=now) is not None
