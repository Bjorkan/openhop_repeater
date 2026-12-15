from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from openhop_core.protocol import LocalIdentity
from repeater.polling.service import PollingService
from repeater.polling.settings import Settings


def daemon():
    identity = LocalIdentity()
    return SimpleNamespace(
        config={"repeater": {"node_name": "test"}},
        local_identity=identity,
        identity_manager=SimpleNamespace(named_identities={"test": (identity, {}, "repeater")}),
        router=SimpleNamespace(inject_packet=AsyncMock()),
        repeater_handler=SimpleNamespace(storage=None),
        neighbors_publisher=None,
        neighbor_scope_helper=None,
        discovery_helper=None,
    )


@pytest.mark.asyncio
async def test_experimental_tx_disabled_no_identity_or_task(tmp_path):
    d = daemon()
    service = PollingService(d, Settings(enabled=True), tmp_path)
    service.start()
    assert service.task is None
    assert service.poll_identity is None
    assert not list(tmp_path.iterdir())
    assert service.status()["request_slots"] == 0
    d.router.inject_packet.assert_not_awaited()
    await service.stop()


@pytest.mark.asyncio
async def test_binding_must_be_acknowledged_on_each_session(tmp_path):
    d = daemon()
    d.config["mqtt_brokers"] = {"polling": {"enabled": True, "experimental_tx": True}}
    service = PollingService(d, Settings.parse(d.config), tmp_path)
    mqtt = MagicMock()
    session = (object(), 1)
    mqtt.polling_session.return_value = session
    receipt = MagicMock()
    receipt.is_published.return_value = False
    mqtt.publish_polling.return_value = receipt
    d.repeater_handler.storage = SimpleNamespace(mqtt_handler=mqtt)
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    assert not await service._bind(session, now)
    assert service.bound_session is None
    receipt.is_published.return_value = True
    assert not await service._bind(session, now)  # rate limited after failure
    service.binding_attempt -= 61
    assert await service._bind(session, now)
    assert service.bound_session == session
    assert mqtt.publish_polling.call_count == 2
    assert await service._bind(session, now)
    assert mqtt.publish_polling.call_count == 2
    new_session = (session[0], 2)
    mqtt.polling_session.return_value = new_session
    assert await service._bind(new_session, now)
    assert mqtt.publish_polling.call_count == 3
    await service.stop()


@pytest.mark.asyncio
async def test_changed_settings_hold_the_old_service(tmp_path):
    d = daemon()
    d.config["mqtt_brokers"] = {"polling": {"enabled": True, "experimental_tx": True}}
    service = PollingService(d, Settings.parse(d.config), tmp_path)
    d.config["mqtt_brokers"]["polling"]["enabled"] = False
    await service.tick()
    assert service.phase == "restart_required"
    d.router.inject_packet.assert_not_awaited()
    await service.stop()


@pytest.mark.asyncio
async def test_selected_broker_change_holds_old_service(tmp_path):
    d = daemon()
    broker = {"name": "Beacon", "enabled": True, "polling": True,
              "format": "meshcoretomqtt", "host": "old.example"}
    d.config["mqtt_brokers"] = {"brokers": [broker], "polling": {
        "enabled": True, "experimental_tx": True, "broker": "Beacon",
        "analyzer_url": "https://example.org", "community": True,
    }}
    service = PollingService(d, Settings.parse(d.config), tmp_path)
    assert service._config_valid()
    broker["host"] = "new.example"
    await service.tick()
    assert service.phase == "restart_required"
    d.router.inject_packet.assert_not_awaited()
    await service.stop()
