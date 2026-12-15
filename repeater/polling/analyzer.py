"""HTTPS-only control-plane client for coordinated JSON polling.

No MQTT credentials or polling private keys are ever transmitted here.
Unknown formats and malformed policy responses fail closed.
"""

import asyncio
import json
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .capacity import node_key

MAX_BODY = 6144
CONTROL_INTERVAL = 600


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate control field")
        result[key] = value
    return result


def _reject_constant(_):
    raise ValueError("nonfinite control value")


def _int(value, minimum, maximum, default):
    return min(maximum, max(minimum, value)) if type(value) is int else default


@dataclass(frozen=True)
class Policy:
    direct_s: int = 3600
    grace_s: int = 1800
    max_requests: int = 2
    blocked: bool = True
    reading_format: str = ""
    version: str = ""
    excluded: frozenset[str] = frozenset()
    node_windows: dict = field(default_factory=dict)
    paused_until: datetime | None = None

    @classmethod
    def parse(cls, body):
        if not isinstance(body, dict):
            raise ValueError("policy must be an object")
        mode = body.get("reading_format")
        if mode != "telemetry":
            raise ValueError("native polling requires telemetry v2")
        # No version guessing: the server must explicitly approve this client
        # when it advertises a minimum plugin version.
        minimum = body.get("min_plugin_version")
        version_blocked = False
        if minimum and "version_ok" not in body:
            try:
                parts = tuple(int(part) for part in str(minimum).split("."))
                version_blocked = len(parts) != 3 or parts > (0, 11, 1)
            except ValueError:
                version_blocked = True
        blocked = (body.get("observer_blocked") is True
                   or body.get("version_ok") is False or version_blocked)
        until = None
        if body.get("paused") is True:
            raw = body.get("paused_until")
            if isinstance(raw, str):
                try:
                    until = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                    if until.tzinfo is None:
                        until = None
                except ValueError:
                    pass
            if until is None:
                blocked = True
        excluded = body.get("excluded_nodes", [])
        windows = body.get("node_windows", {})
        if not isinstance(excluded, list) or not isinstance(windows, dict):
            raise ValueError("invalid policy target restrictions")
        if len(excluded) > 1024 or len(windows) > 1024:
            raise ValueError("too many policy restrictions")
        return cls(
            direct_s=_int(body.get("direct_s"), 1800, 86400, 3600),
            grace_s=_int(body.get("grace_s"), 600, 7200, 1800),
            max_requests=_int(body.get("max_requests"), 1, 3, 2),
            blocked=blocked,
            reading_format=mode,
            version=str(body.get("version") or "")[:15],
            excluded=frozenset(node_key(k) for k in excluded),
            node_windows={
                node_key(k): _int(v, 1800, 86400, 86400)
                for k, v in windows.items() if not (type(v) is int and v <= 0)
            },
            paused_until=until,
        )

    def permits(self, key, now: datetime):
        return (
            not self.blocked and self.reading_format == "telemetry"
            and key not in self.excluded
            and (self.paused_until is None or now >= self.paused_until)
        )


class AnalyzerClient:
    def __init__(self, base_url, observer, *, timeout=10):
        parts = urlsplit(base_url)
        if (
            parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.password is not None or parts.query or parts.fragment
        ):
            raise ValueError("analyzer must be an HTTPS URL without credentials")
        self.base = base_url.rstrip("/")
        self.host = parts.netloc.lower()
        self.observer = node_key(observer)
        self.timeout = timeout
        self._opener = build_opener(_NoRedirect())

    def _get(self, endpoint):
        query = urlencode({
            "observer": self.observer,
            "plugin_version": "0.11.1",
            "client": "openhop.native_polling",
            "client_version": "0.1.0",
        })
        request = Request(
            f"{self.base}/api/guest-polling/{endpoint}?{query}",
            headers={"Accept": "application/json"},
        )
        with self._opener.open(request, timeout=self.timeout) as response:
            if response.status != 200:
                raise ValueError("control endpoint did not return 200")
            body = response.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            raise ValueError("control response exceeds size limit")
        result = json.loads(body, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
        if not isinstance(result, dict):
            raise ValueError("control response must be an object")
        return result

    async def refresh(self, *, community=True):
        """Return a complete owners/policy snapshot, never a partial update."""
        if not community:
            return {}, Policy.parse(await asyncio.to_thread(self._get, "policy"))
        owners = await asyncio.to_thread(self._get, "owners")
        nodes = owners.get("nodes")
        if not isinstance(nodes, dict):
            raise ValueError("missing owners nodes")
        normalized = {}
        for key, value in nodes.items():
            key = node_key(key)
            if key in normalized or not isinstance(value, dict):
                raise ValueError("invalid owners entry")
            normalized[key] = value
        raw_policy = owners.get("policy")
        if raw_policy is None:
            raw_policy = await asyncio.to_thread(self._get, "policy")
        return normalized, Policy.parse(raw_policy)
