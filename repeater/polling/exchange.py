"""One direct guest poll using the daemon's existing packet injector.

The calling service must enforce policy,
fresh neighbor reachability, duty cycle and persistent admin-stop state.
"""

import asyncio
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from openhop_core.protocol import polling


@dataclass(frozen=True)
class Result:
    state: str
    measurement: dict | None = None
    sampled_at: datetime | None = None
    access: str | None = None
    password: str | None = field(default=None, repr=False, compare=False)


@dataclass
class _Session:
    access: str
    credential: bytes
    last_login: float
    last_route: float
    password: str | None = field(default=None, repr=False)
    misses: int = 0
    needs_route: bool = False


class DirectExchange:
    def __init__(self, identity, injector, *, can_send, timeout=10.0, safety_state=None):
        self.identity = identity
        self.injector = injector
        self.can_send = can_send
        self.timeout = max(10.0, timeout)
        self.safety_state = safety_state
        self._lock = asyncio.Lock()
        self._pending = None
        self._recent_tags = set()
        self._login_fingerprints = set()
        self._sessions = {}

    def _tag(self, target):
        if self.safety_state is not None:
            return self.safety_state.timestamp(target.hex(), request=True)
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
            if tag in self._recent_tags or (
                self.safety_state is not None
                and tag in self.safety_state.recent.get(target.hex(), ())
            ):
                return False
            access = polling.login_access(body)
            if access is None:
                return False
            fingerprint = hashlib.sha256(
                target + tag.to_bytes(4, "little") + body[:8]
            ).digest()
            if fingerprint in self._login_fingerprints:
                return False
            if len(self._login_fingerprints) >= 1024:
                self._login_fingerprints.pop()
            self._login_fingerprints.add(fingerprint)
            if access == "admin" and self.safety_state is not None:
                try:
                    self.safety_state.stop_admin(target.hex())
                except Exception as exc:
                    future.set_exception(exc)
                    return True
            future.set_result((access, bool(getattr(packet, "is_route_flood", lambda: False)())))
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

    async def _wait(self, target, tag, packet, *, timeout=None, teach=False):
        future = asyncio.get_running_loop().create_future()
        self._pending = (target, tag, future)
        try:
            if not await self._send(packet):
                return None
            if teach and not future.done():
                await asyncio.sleep(1)
                if not future.done():
                    await self._send(polling.build_direct_path(self.identity, target))
            return await asyncio.wait_for(future, timeout or self.timeout)
        except asyncio.TimeoutError:
            return None
        finally:
            self._pending = None
            if not future.done():
                future.cancel()

    async def revoke_admin(self, target: bytes):
        """Best-effort removal, followed by a blank login verification.

        Only our own key is removed. The durable admin stop is never cleared,
        even if verification succeeds. No data requests during this drill.
        """
        if self.safety_state is None or target.hex() not in self.safety_state.admin_stops:
            raise RuntimeError("admin stop must be recorded before removal")
        async with self._lock:
            self._sessions.pop(target, None)
            packet = polling.build_self_revoke(
                self.identity, target, self.safety_state.timestamp()
            )
            try:
                if not await self._send(packet):
                    return False
                await asyncio.sleep(10)
                for attempt in range(3):
                    if attempt:
                        await asyncio.sleep(8)
                    login = polling.build_login(
                        self.identity, target, self.safety_state.timestamp(), ""
                    )
                    answer = await self._wait(target, None, login, timeout=20.0, teach=True)
                    if answer and answer[0] in ("guest", "read_only", "read_write"):
                        return True
                return False
            except asyncio.TimeoutError:
                return False

    def prune(self, held):
        self._sessions = {k: v for k, v in self._sessions.items() if k.hex() in held}

    @staticmethod
    def _credential(password):
        return hashlib.sha256(password.encode("ascii") if isinstance(password, str) else password).digest()

    async def _teach(self, target):
        try:
            if await self._send(polling.build_direct_path(self.identity, target)):
                await asyncio.sleep(1)
                return True
        except asyncio.TimeoutError:
            pass
        return False

    async def _request(self, target, kind, access, password, include_gps):
        tag = self._tag(target)
        request = polling.build_request(
            self.identity, target, tag, kind, secrets.token_bytes(4)
        )
        reply = await self._wait(target, tag, request)
        if reply is None:
            return Result("no_reply", access=access, password=password)
        packet, body, sampled_at = reply
        try:
            measurement = (
                polling.parse_status(body) if kind == polling.STATUS
                else polling.parse_telemetry(body, include_gps=include_gps)
            )
        except ValueError:
            return Result("no_reply", access=access, password=password)
        measurement.update(
            tag=tag, packet_hash=polling.packet_hash(packet.get_payload_type(), packet.get_payload()),
            snr=round(max(-30.0, min(30.0, packet.get_snr())), 1), rssi=int(packet.rssi),
        )
        if packet.get_path_hash_count() == 0:
            measurement["reply_hops"] = 0
        elif packet.is_route_flood():
            measurement["reply_hops"] = packet.get_path_hash_count()
        return Result("ok", measurement, sampled_at, access, password)

    @staticmethod
    def _record(session, result):
        session.misses = 0 if result.state == "ok" else session.misses + 1
        session.needs_route = result.state != "ok" or (result.measurement or {}).get("reply_hops") != 0

    async def run(self, target: bytes, *, login_timestamp: int, kind,
                  password="", include_gps=False, passwords=None):
        """One guest poll, with bounded retry and a daily role recheck.

        Only the last known successful credential may use the fast path.
        A changed envelope/password forces a new login. No admin data request
        can follow an admin login response.
        """
        async with self._lock:
            if self.safety_state and target.hex() in self.safety_state.admin_stops:
                return Result("admin_stop")
            candidates = (password,) if passwords is None else tuple(passwords)
            if not candidates or kind not in (polling.STATUS, polling.TELEMETRY):
                return Result("login_failed")
            previous = self._sessions.get(target)
            credential_matches = previous and any(
                previous.credential == self._credential(pw) for pw in candidates
            )
            if credential_matches and time.monotonic() - previous.last_login < 86400:
                if previous.needs_route or time.monotonic() - previous.last_route >= 86400:
                    if await self._teach(target):
                        previous.last_route = time.monotonic()
                    else:
                        result = Result("no_reply", access=previous.access, password=previous.password)
                        self._record(previous, result)
                        return result
                result = await self._request(target, kind, previous.access, previous.password, include_gps)
                if result.state != "ok":
                    await asyncio.sleep(8)
                    result = await self._request(target, kind, previous.access, previous.password, include_gps)
                self._record(previous, result)
                if result.state == "ok" or previous.misses % 3 != 0:
                    return result
                # Every third missed poll rechecks the login, not just the data path.
                if self.safety_state is not None:
                    login_timestamp = self.safety_state.timestamp()

            if previous is not None:
                await self._teach(target)
                self._sessions.pop(target, None)
                if self.safety_state is not None:
                    login_timestamp = self.safety_state.timestamp()

            answer = None
            for i, password in enumerate(candidates[:2]):
                if i:
                    if self.safety_state is None:
                        break
                    await asyncio.sleep(8)
                    login_timestamp = self.safety_state.timestamp()
                login = polling.build_login(self.identity, target, login_timestamp, password)
                answer = await self._wait(target, None, login)
                if answer is not None:
                    break
            if answer is None:
                return Result("login_failed")
            access, flooded = answer
            if access == "admin":
                return Result("admin_stop")
            if flooded:
                await asyncio.sleep(15)
            learned = password if isinstance(password, str) and password in ("", "hello") else None
            session = _Session(access, self._credential(password), time.monotonic(), 0, learned)
            self._sessions[target] = session
            if not await self._teach(target):
                result = Result("no_reply", access=access, password=learned)
                self._record(session, result)
                return result
            session.last_route = time.monotonic()
            result = await self._request(target, kind, access, learned, include_gps)
            self._record(session, result)
            return result
