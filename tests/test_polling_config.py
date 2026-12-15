import pytest
from repeater.polling.settings import Settings, validate_broker


def test_coordinator_requires_compatible_existing_broker():
    raw = {"enabled": True, "community": True, "offer_unused_slots": True,
           "broker": "Beacon", "analyzer_url": "https://beacon.example.org"}
    settings = Settings.parse({"mqtt_brokers": {"polling": raw}})
    broker = {"name": "Beacon", "enabled": True, "format": "meshcoretomqtt", "polling": True}
    validate_broker(settings, {"brokers": [broker]})
    for invalid in ([], [broker, broker], [dict(broker, polling=False)],
                    [dict(broker, format="mqtt")], [dict(broker, base_topic="custom")]):
        with pytest.raises(ValueError):
            validate_broker(settings, {"brokers": invalid})


def test_invalid_analyzer_rejected_before_save():
    with pytest.raises(ValueError):
        Settings.parse({"mqtt_brokers": {"polling": {
            "enabled": True, "broker": "Beacon", "analyzer_url": "http://example.org",
        }}})
