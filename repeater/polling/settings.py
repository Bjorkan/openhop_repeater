"""Validate the restart-scoped native polling configuration."""

from dataclasses import dataclass
from urllib.parse import urlsplit

from .capacity import Capacity


@dataclass(frozen=True)
class Settings:
    enabled: bool = False
    experimental_tx: bool = False
    capacity: Capacity = Capacity()
    broker: str = ""
    analyzer_url: str = ""
    interval_minutes: int = 60
    status_interval_hours: int = 6
    community: bool = False
    include_gps: bool = False

    @classmethod
    def parse(cls, config):
        mqtt = config.get("mqtt_brokers") or {}
        raw = mqtt.get("polling", {})
        if not isinstance(raw, dict):
            raise ValueError("mqtt_brokers.polling must be a mapping")
        enabled = raw.get("enabled", False)
        if type(enabled) is not bool:
            raise ValueError("polling enabled must be boolean")
        known = {"enabled", "experimental_tx", "max_targets", "interval_minutes", "targets",
                 "community", "offer_unused_slots", "analyzer_url", "broker", "include_gps", "status_interval_hours"}
        if set(raw) - known:
            raise ValueError("unknown polling setting")
        if not enabled:
            return cls()
        for key in ("experimental_tx", "community", "offer_unused_slots", "include_gps"):
            if type(raw.get(key, False)) is not bool:
                raise ValueError(f"{key} must be boolean")
        targets = raw.get("targets", [])
        if not isinstance(targets, list):
            raise ValueError("targets must be a list of full public keys")
        community = raw.get("community", False)
        offer = raw.get("offer_unused_slots", False)
        broker = raw.get("broker", "")
        url = raw.get("analyzer_url", "")
        if not isinstance(broker, str) or not isinstance(url, str):
            raise ValueError("broker and analyzer_url must be strings")
        if (community or offer) and not (community and broker and url):
            raise ValueError("community offers require a coordinator broker and HTTPS analyzer")
        if bool(url) != bool(broker):
            raise ValueError("analyzer_url and broker must be configured together")
        if url:
            parts = urlsplit(url)
            if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment):
                raise ValueError("analyzer_url must be HTTPS without credentials")
            _ = parts.port  # reject invalid ports
        minutes = raw.get("interval_minutes", 60)
        if type(minutes) is not int or not 30 <= minutes <= 1440:
            raise ValueError("interval_minutes must be 30–1440")
        hours = raw.get("status_interval_hours", 6)
        if type(hours) is not int or hours not in (1, 3, 6, 12, 24):
            raise ValueError("status_interval_hours must be 1, 3, 6, 12 or 24")
        return cls(
            enabled=True, experimental_tx=raw.get("experimental_tx", False),
            capacity=Capacity(tuple(targets), raw.get("max_targets", 8), offer),
            broker=broker, analyzer_url=url, interval_minutes=minutes, status_interval_hours=hours,
            community=community, include_gps=raw.get("include_gps", False),
        )



def validate_broker(settings, mqtt_config):
    """Reject ambiguous or incompatible selected slots before saving."""
    if not settings.enabled or not settings.broker:
        return
    matches = [
        b for b in mqtt_config.get("brokers", [])
        if isinstance(b, dict) and b.get("name") == settings.broker
    ]
    if len(matches) != 1:
        raise ValueError("select exactly one existing named MQTT broker")
    broker = matches[0]
    if (broker.get("enabled") is not True or broker.get("polling") is not True
        or broker.get("format") not in ("letsmesh", "waev", "meshcoretomqtt")):
        raise ValueError("polling requires an enabled, opted-in MC2MQTT broker")
    if broker.get("base_topic"):
        raise ValueError("polling requires the default MeshCore topic prefix")
