from datetime import datetime, timezone

import pytest

from openhop_core.protocol import LocalIdentity
from repeater.polling.capacity import Capacity
from repeater.polling.messages import build_claim, build_pollkey, build_reading

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)
STAMP = "2026-12-15T00:00:00.000000+00:00"
A, B = "aa" * 32, "bb" * 32


def test_binding_has_both_signatures():
    node, poll = LocalIdentity(), LocalIdentity()
    msg = build_pollkey(node, poll, origin="test", timestamp=NOW)
    text = f"corescope-poll-key/v1|{msg['origin_id'].lower()}|{msg['poll_key']}|{STAMP}"
    assert node.verify(text.encode(), bytes.fromhex(msg["sig"]))
    assert poll.verify(text.encode(), bytes.fromhex(msg["poll_key_sig"]))
    with pytest.raises(ValueError):
        build_pollkey(node, node, origin="test", timestamp=NOW)


def test_claim_signed_local_priority_and_remaining_slots():
    node, poll = LocalIdentity(), LocalIdentity()
    msg = build_claim(
        node, poll, origin="test", timestamp=NOW, analyzer_host="example.org",
        capacity=Capacity((B,), 3, True), assigned=(A,), community=True,
        interval_minutes=60, target_states={A: {"state": "ok", "access": "guest"}},
    )
    assert msg["request_slots"] == 1
    assert [n["requested"] for n in msg["nodes"]] == [False, True]
    text = (
        f"corescope-claim/v2|{msg['origin_id'].lower()}|example.org|{STAMP}|"
        f"true|true|1|3|{msg['poll_key']}|{A}:ok:0:1:own:guest,{B}:pending:0:0:own:"
    )
    assert node.verify(text.encode(), bytes.fromhex(msg["sig"]))


def test_reading_signature_and_no_secret_fields():
    node, poll = LocalIdentity(), LocalIdentity()
    msg = build_reading(
        node, poll, origin="test", timestamp=NOW, sampled_at=NOW, target=A,
        method="telemetry", requested=False, access="guest", key="own",
        measurement={"battery_mv": 4220, "temperature_c": -1.5, "snr": 9.2,
                     "rssi": -87, "reply_hops": 0, "tag": 1, "lpp": "017401a6",
                     "password": "do-not-publish"},
    )
    text = (
        f"corescope-reading/v2|2|{msg['origin_id'].lower()}|{STAMP}|{A}|telemetry|"
        f"{STAMP}|4220|-15|92|-87|0|1||017401a6||0|{msg['readings'][0]['poll_key']}|guest|own"
    )
    assert node.verify(text.encode(), bytes.fromhex(msg["sig"]))
    assert "password" not in msg["readings"][0]
    assert not node.verify(text.replace("4220", "4221").encode(), bytes.fromhex(msg["sig"]))
