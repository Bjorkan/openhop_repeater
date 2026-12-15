import time

import pytest

from repeater.polling.settings import Settings
from repeater.polling.state import SafetyState

A = "aa" * 32


def test_safety_state_survives_restart(tmp_path):
    path = tmp_path / "state.json"
    first = SafetyState(path)
    tag = first.timestamp(A, request=True)
    first.mark_attempt(A)
    first.stop_admin(A)
    second = SafetyState(path)
    assert second.admin_stops == {A}
    assert second.recent[A] == [tag]
    assert second.last_attempt[A] <= time.time()
    assert second.timestamp() > tag
    assert path.stat().st_mode & 0o777 == 0o600


def test_settings_are_opt_in():
    assert not Settings.parse({}).enabled
    config = {"mqtt_brokers": {"polling": {"enabled": True, "targets": [A]}}}
    settings = Settings.parse(config)
    assert settings.capacity.local == (A,)
    assert not settings.experimental_tx
    config["mqtt_brokers"]["polling"]["offer_unused_slots"] = True
    with pytest.raises(ValueError):
        Settings.parse(config)
