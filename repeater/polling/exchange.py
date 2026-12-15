"""One direct guest poll using the daemon's existing packet injector.

Not automatically started by the daemon yet. The caller must enforce policy,
fresh neighbor reachability, duty cycle and persistent admin-stop state.
"""

import asyncio
import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from openhop_core.protocol import polling


@dataclass(frozen=True)
class Result:
    state: str
    measurement: dict | None = None
    sampled_at: datetime | None = None
    access: str | None = None


class DirectExchange:
    def __init__(self, identity, injector, *, can_send, timeout=10.0):
        self.identity = identity
        self.injector = injector
        self.can_send = can_send
        self.timeout = max(10.0, timeout)
        self._lock = asyncio.Lock()
        self._pending = None
        self._recent_tags = set()
        self._login_fingerprints = set()

    def _tag(self):
        while True:
            tag = secrets.randbits(32)
            if tag not in self._recent_tags:
                self._recent_tags.add(tag)
                return tag

    async def process_response_packet(self, packet):
        """Return True only for a matching authenticated pending reply."""
        pending = self._pending
        if pending is None:
            return False
        target, expected_tag, future = pending
        if future.done():
            return False
        decoded = polling.decode_reply(self.identity, target, packet)
        if decoded is None:
            return False
        tag, body = decoded
        if expected_tag is None:
            if tag in self._recent_tags:
                return False
            access = polling.login_access(body)
            if access is None:
                return False
            fingerprint = hashlib.sha256(
                target + tag.to_bytes(4, "little") + body[:8]
            ).digest()
            if fingerprint in self._login_fingerprints:
                return False
            self._login_fingerprints.add(fingerprint)
            future.set_result(access)
        elif tag == expected_tag:
            future.set_result((packet, body, datetime.now(timezone.utc)))
        else:
            return False
        return True

    async def _send(self, packet):
        # Defense in depth: no packet built by the polling path can flood.
        if not packet.is_route_direct() or packet.get_path_hash_count() != 0:
            raise ValueError("poll transmissions must be zero-hop direct")
        if not self.can_send(packet):
            return False
        return bool(await asyncio.wait_for(
            self.injector(packet, wait_for_ack=False), 30.0
        ))

    async def _wait(self, target, tag, packet):
        future = asyncio.get_running_loop().create_future()
        self._pending = (target, tag, future)
        try:
            if not await self._send(packet):
                return None
            return await asyncio.wait_for(future, self.timeout)
        except asyncio.TimeoutError:
            return None
        finally:
            self._pending = None
            if not future.done():
                future.cancel()

    async def run(self, target: bytes, *, login_timestamp: int, kind,
                  password="", include_gps=False):
        """Perform login, teach zero-hop route, request one reading.

        An admin answer is returned as admin_stop with no additional traffic.
        The service must persist this stop before allowing any further poll.
        This first exchange has no automatic retries or custom admin commands.
        """
        async with self._lock:
            login = polling.build_login(
                self.identity, target, login_timestamp, password
            )
            access = await self._wait(target, None, login)
            if access is None:
                return Result("login_failed")
            if access == "admin":
                return Result("admin_stop")
            try:
                if not await self._send(polling.build_direct_path(self.identity, target)):
                    return Result("no_reply", access=access)
            except asyncio.TimeoutError:
                return Result("no_reply", access=access)
            await asyncio.sleep(1)
            tag = self._tag()
            request = polling.build_request(
                self.identity, target, tag, kind, secrets.token_bytes(4)
            )
            reply = await self._wait(target, tag, request)
            if reply is None:
                return Result("no_reply", access=access)
            packet, body, sampled_at = reply
            try:
                measurement = (
                    polling.parse_status(body) if kind == polling.STATUS
                    else polling.parse_telemetry(body, include_gps=include_gps)
                )
            except ValueError:
                return Result("no_reply", access=access)
            measurement.update(
                tag=tag,
                packet_hash=polling.packet_hash(
                    packet.get_payload_type(), packet.get_payload()
                ),
                snr=round(max(-30.0, min(30.0, packet.get_snr())), 1),
                rssi=int(packet.rssi),
            )
            # Flooded replies are accepted, but their actual hop count is not
            # inferred from a mutable route. Leave reply_hops unknown.
            if packet.is_route_direct() and packet.get_path_hash_count() == 0:
                measurement["reply_hops"] = 0
            return Result("ok", measurement, sampled_at, access)
