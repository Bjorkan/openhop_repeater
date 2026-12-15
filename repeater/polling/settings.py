"""Validate the restart-scoped native polling configuration."""

from dataclasses import dataclass

from .capacity import Capacity


@dataclass(frozen=True)
class Settings:
    enabled: bool = False
    experimental_tx: bool = False
    capacity: Capacity = Capacity()
    broker: str = ""
    analyzer_url: str = ""
    interval_minutes: int = 60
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
        minutes = raw.get("interval_minutes", 60)
        if type(minutes) is not int or not 30 <= minutes <= 1440:
            raise ValueError("interval_minutes must be 30–1440")
        return cls(
            enabled=True, experimental_tx=raw.get("experimental_tx", False),
            capacity=Capacity(tuple(targets), raw.get("max_targets", 8), offer),
            broker=broker, analyzer_url=url, interval_minutes=minutes,
            community=community, include_gps=raw.get("include_gps", False),
        )
