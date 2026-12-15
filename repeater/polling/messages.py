"""Signed JSON messages for the shared observer polling protocol.

Only the public half of the device polling identity is published. A signature
attests to the reporting observer, not to the target's physical measurement.
"""

from datetime import datetime, timezone
from decimal import Decimal
import re

from .capacity import Capacity, node_key

_STATES = {"pending", "ok", "no_reply", "login_failed", "admin_stop", "not_direct"}
_ACCESS = {"guest", "read_only", "read_write"}
_STATS = {
    "uptime_secs", "noise_floor", "last_rssi", "last_snr", "tx_queue",
    "packets_recv", "packets_sent", "recv_flood", "recv_direct", "sent_flood",
    "sent_direct", "tx_air_secs", "rx_air_secs", "flood_dups", "direct_dups",
    "recv_errors", "err_events",
}


def _stamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must be timezone aware")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _header(identity, origin, timestamp, version):
    return {
        "v": version,
        "origin": origin,
        "origin_id": identity.get_public_key().hex().upper(),
        "timestamp": _stamp(timestamp),
        "plugin": "openhop.native_polling/0.1.0",
    }


def _poll_key(identity, polling_identity):
    public_key = polling_identity.get_public_key()
    if public_key == identity.get_public_key():
        raise ValueError("polling identity must differ from node identity")
    return node_key(public_key.hex())


def _sign(identity, message, parts):
    message["sig"] = identity.sign("|".join(parts).encode()).hex()
    return message


def build_pollkey(identity, polling_identity, *, origin, timestamp):
    msg = _header(identity, origin, timestamp, 1)
    msg["poll_key"] = _poll_key(identity, polling_identity)
    parts = ["corescope-poll-key/v1", msg["origin_id"].lower(),
             msg["poll_key"], msg["timestamp"]]
    msg["poll_key_sig"] = polling_identity.sign("|".join(parts).encode()).hex()
    return _sign(identity, msg, parts)


def build_claim(
    identity, polling_identity, *, origin, timestamp, analyzer_host,
    capacity: Capacity, assigned, community: bool, interval_minutes: int,
    target_states=None, excluded=(), policy_version="",
):
    """Build a signed snapshot; callers pass only currently held assignments.

    Host is the normalized analyzer host[:port], never its URL or credentials.
    State metadata is allowlisted so passwords cannot leak into claims.
    """
    if not re.fullmatch(r"[a-z0-9.:[\]-]+", analyzer_host):
        raise ValueError("invalid analyzer host")
    if type(community) is not bool or type(interval_minutes) is not int:
        raise ValueError("invalid claim settings")
    if not 30 <= interval_minutes <= 1440:
        raise ValueError("invalid polling interval")
    assigned = tuple(dict.fromkeys(node_key(k) for k in assigned))
    assigned = tuple(k for k in assigned if k not in capacity.local)
    if len(assigned) > capacity.offered or (assigned and not community):
        raise ValueError("assignments exceed offered capacity")
    msg = _header(identity, origin, timestamp, 2)
    msg.update(
        poll_url=analyzer_host,
        poll_key=_poll_key(identity, polling_identity),
        community=community,
        accepts_requests=community and capacity.offer_unused,
        max_slots=capacity.max_slots,
        request_slots=capacity.free_slots(assigned) if community else 0,
        poll_interval=interval_minutes,
        nodes=[],
        policy_version=policy_version,
    )
    target_states = target_states or {}
    excluded = set(excluded)
    for key in (*capacity.local, *assigned):
        if key in excluded:
            continue
        state = target_states.get(key, {})
        node = {
            "node_id": key,
            "state": state.get("state", "pending"),
            "misses": state.get("misses", 0),
            "requested": key in assigned,
            "key": state.get("key", "own"),
            "reply_hops": state.get("reply_hops", 0),
            "via": None,
        }
        if (
            node["state"] not in _STATES or type(node["misses"]) is not int
            or not 0 <= node["misses"] <= 255 or node["key"] not in ("own", "password")
        ):
            raise ValueError("invalid target state")
        if "access" in state:
            if state["access"] not in _ACCESS:
                raise ValueError("invalid access role")
            node["access"] = state["access"]
        for advisory in ("last_attempt", "last_ok", "snr"):
            if advisory in state:
                node[advisory] = state[advisory]
        msg["nodes"].append(node)
    nodes = sorted(
        f'{n["node_id"]}:{n["state"]}:{n["misses"]}:{int(n["requested"])}:'
        f'{n["key"]}:{n.get("access", "")}'
        for n in msg["nodes"]
    )
    parts = [
        "corescope-claim/v2", msg["origin_id"].lower(), analyzer_host,
        msg["timestamp"], str(community).lower(), str(msg["accepts_requests"]).lower(),
        str(msg["request_slots"]), str(msg["max_slots"]), msg["poll_key"], ",".join(nodes),
    ]
    return _sign(identity, msg, parts)


def _scaled(value, scale):
    if type(value) not in (int, float):
        raise ValueError("expected numeric reading")
    fixed = Decimal(str(value)) * scale
    if not fixed.is_finite() or fixed != fixed.to_integral_value():
        raise ValueError("reading has excess precision")
    return str(int(fixed))


def build_reading(
    identity, polling_identity, *, origin, timestamp, sampled_at, target,
    method, requested, measurement, access=None, key=None,
):
    """Sign one decoded reading; measurement must already be privacy-filtered."""
    if method not in ("telemetry", "status") or type(requested) is not bool:
        raise ValueError("invalid reading type")
    if (access is None) != (key is None) or (
        access is not None and (access not in _ACCESS or key not in ("own", "password"))
    ):
        raise ValueError("invalid access metadata")
    msg = _header(identity, origin, timestamp, 2)
    reading = {
        "node_id": node_key(target),
        "method": method,
        "sampled_at": _stamp(sampled_at),
        "source": "poll",
        "requested": requested,
        "poll_key": _poll_key(identity, polling_identity),
    }
    for name in ("battery_mv", "rssi", "reply_hops", "tag"):
        if name in measurement:
            value = measurement[name]
            if type(value) is not int or (name == "reply_hops" and value < 0):
                raise ValueError("invalid integer reading")
            reading[name] = value
    for name, limit in (("temperature_c", 3276.8), ("snr", 30)):
        if name in measurement:
            value = measurement[name]
            _scaled(value, 10)
            if abs(value) > limit:
                raise ValueError("reading outside wire range")
            reading[name] = value
    for name, pattern in (("packet_hash", r"[0-9a-fA-F]{16}"),
                          ("lpp", r"(?:[0-9a-fA-F]{2}){0,160}")):
        if name in measurement:
            value = measurement[name]
            if not isinstance(value, str) or not re.fullmatch(pattern, value):
                raise ValueError("invalid hex reading")
            reading[name] = value.lower()
    stats = []
    if "stats" in measurement:
        values = measurement["stats"]
        if not isinstance(values, dict) or set(values) - _STATS:
            raise ValueError("invalid status fields")
        for name, value in sorted(values.items()):
            if name == "last_snr":
                encoded = _scaled(value, 100)
                if abs(value) > 8192:
                    raise ValueError("status SNR outside wire range")
            elif type(value) is int:
                encoded = str(value)
            else:
                raise ValueError("invalid integer stat")
            stats.append(f"{name}={encoded}")
        reading["stats"] = dict(values)
    if access is not None:
        reading.update(access=access, key=key)
    msg["readings"] = [reading]

    def opt(name, scale=None):
        if name not in reading:
            return ""
        return _scaled(reading[name], scale) if scale else str(reading[name])

    parts = [
        "corescope-reading/v2", "2", msg["origin_id"].lower(), msg["timestamp"],
        reading["node_id"], method, reading["sampled_at"], opt("battery_mv"),
        opt("temperature_c", 10), opt("snr", 10), opt("rssi"), opt("reply_hops"),
        opt("tag"), opt("packet_hash"), opt("lpp"), ",".join(stats),
        str(int(requested)), reading["poll_key"], access or "", key or "",
    ]
    return _sign(identity, msg, parts)
