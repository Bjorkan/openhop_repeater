"""Native polling service using the repeater's existing MQTT and radio paths.

Experimental TX is disabled unless explicitly enabled. Settings are restart
scoped; an in-process change stops the old service instead of using stale
credentials, targets or coordinator state.
"""

import asyncio
import copy
import logging
import time
from datetime import datetime, timezone
from pathlib import Path

from openhop_core.protocol import polling

from .analyzer import AnalyzerClient, CONTROL_INTERVAL, Policy
from .capacity import Capacity, node_key
from .clock import clock_synchronized
from .exchange import DirectExchange
from .identity import load_polling_identity
from .messages import build_claim, build_pollkey, build_reading
from .passwords import Passwords
from .scheduler import Scheduler
from .routes import DirectRoutes
from .settings import Settings, validate_broker
from .state import SafetyState

logger = logging.getLogger(__name__)


class PollingService:
    def __init__(self, daemon, settings: Settings, storage_dir: Path):
        self.daemon = daemon
        self.settings = settings
        self.node_identity = daemon.local_identity
        self.origin = daemon.config["repeater"]["node_name"]
        self.poll_identity = None
        self.safety = None
        self.exchange = None
        self.scheduler = Scheduler(settings.capacity, settings.interval_minutes * 60)
        self.client = None
        self.policy = Policy()
        self.owners = {}
        self.owners_at = -float("inf")
        self.control_attempt = -float("inf")
        self.first_claim = None
        self.claim_attempt = -float("inf")
        self.last_claim_at = -float("inf")
        self.binding_attempt = -float("inf")
        self.binding_session = None
        self.claim_signature = None
        self.bound_session = None
        self.assigned = ()
        self.results = {}
        self.outbox = {}
        self.last_status = {}
        self.passwords = Passwords()
        self.task = None
        self.stopped = False
        self.phase = "experimental_tx_disabled"
        self.admin_drill = False
        self.routes = DirectRoutes()
        self.active_radio = None
        self.started_at = time.monotonic()
        self.broker_config = self._selected_broker_config()
        if not settings.experimental_tx:
            return
        validate_broker(settings, daemon.config.get("mqtt_brokers") or {})
        directory = Path(storage_dir) / "polling"
        self.poll_identity = load_polling_identity(directory / "device.key", self._prefixes())
        self.safety = SafetyState(directory / "state.json")
        self.scheduler.admin_stops.update(self.safety.admin_stops)
        # Carry cooldown across reboot rather than sending all targets at boot.
        wall, mono = time.time(), time.monotonic()
        for key, last in self.safety.last_attempt.items():
            self.scheduler.last[key] = mono - max(0, wall - last)
        for key, until in self.safety.backoff_until.items():
            self.scheduler.backoff_until[key] = mono + max(0, until - wall)
        self.last_status = {k: mono - max(0, wall - last) for k, last in self.safety.last_status.items()}
        if settings.analyzer_url:
            self.client = AnalyzerClient(
                settings.analyzer_url, self.node_identity.get_public_key().hex()
            )
        self.exchange = DirectExchange(
            self.poll_identity, self._inject,
            can_send=self._can_send, safety_state=self.safety,
        )
        self.phase = "starting"

    def _prefixes(self):
        manager = self.daemon.identity_manager
        return {entry[0].get_public_key()[0] for entry in manager.named_identities.values()}

    @property
    def busy(self):
        return self.scheduler.active is not None

    def _selected_broker_config(self):
        if not self.settings.broker:
            return None
        mqtt = self.daemon.config.get("mqtt_brokers") or {}
        return copy.deepcopy(next((b for b in mqtt.get("brokers", [])
                                   if isinstance(b, dict) and b.get("name") == self.settings.broker), None))

    def _config_valid(self):
        try:
            validate_broker(self.settings, self.daemon.config.get("mqtt_brokers") or {})
            return (
                not self.stopped
                and Settings.parse(self.daemon.config) == self.settings
                and self.daemon.local_identity is self.node_identity
                and self.daemon.config["repeater"]["node_name"] == self.origin
                and self._selected_broker_config() == self.broker_config
                and self.poll_identity.get_public_key()[0] not in self._prefixes()
                and not self.safety.failed
            )
        except (ValueError, AttributeError, TypeError, KeyError):
            return False

    def _radio_ids(self):
        budgets = getattr(self.daemon.repeater_handler, "airtime_budgets", None)
        return list(budgets.radio_ids) if budgets is not None else []

    def _multi(self):
        return len(self._radio_ids()) > 1

    def observe_direct_advert(self, key, radio_id, snr):
        if radio_id in self._radio_ids():
            self.routes.observe(key, radio_id, now=time.monotonic(), snr=float(snr))

    async def _inject(self, packet, **kwargs):
        if self._multi():
            if self.active_radio not in self._radio_ids():
                return False
            kwargs["preferred_tx_radio_id"] = self.active_radio
        return await self.daemon.router.inject_packet(packet, **kwargs)

    def _radio_busy(self):
        neighbors = self.daemon.neighbors_publisher
        scope = self.daemon.neighbor_scope_helper
        discovery = self.daemon.discovery_helper
        return bool(
            (neighbors and (neighbors._active or neighbors._queries_in_flight))
            or (scope and scope.active)
            or (discovery and getattr(discovery, "session_active", False))
        )

    def _can_send(self, packet):
        if not self._config_valid() or self._radio_busy() or not clock_synchronized():
            return False
        if (self.daemon.config.get("repeater") or {}).get("mode") == "no_tx":
            return False
        if not self.admin_drill and self.scheduler.active not in self._neighbors():
            return False
        if self.client and not self.admin_drill:
            if not self.policy.permits(self.scheduler.active, datetime.now(timezone.utc)):
                return False
            if self.scheduler.active in self.assigned:
                if time.monotonic() - self.owners_at > 900 or self._session() != self.bound_session or self.bound_session is None:
                    return False
        if self._multi():
            if self.active_radio not in self._radio_ids():
                return False
            manager = self.daemon.repeater_handler.airtime_budgets.for_radio(self.active_radio)
        else:
            manager = getattr(self.daemon.repeater_handler, "airtime_mgr", None)
        if manager is None:
            return False
        can_tx, _ = manager.can_transmit(manager.calculate_airtime(packet.get_raw_length()))
        return bool(can_tx)

    def _storage(self):
        return getattr(self.daemon.repeater_handler, "storage", None)

    def _neighbors(self):
        storage = self._storage()
        if storage is None:
            return {}
        now = time.time()
        result = {}
        for raw, info in (storage.get_neighbors() or {}).items():
            if not info.get("is_repeater") or not info.get("zero_hop"):
                continue
            try:
                key = node_key(raw)
                age = now - float(info.get("last_seen", 0))
            except (TypeError, ValueError):
                continue
            if 0 <= age < 86400 and key != self.node_identity.get_public_key().hex():
                if self._multi() and self.routes.choose(key, self._radio_ids(), now=time.monotonic()) is None:
                    continue
                result[key] = age
        return result

    def _mqtt(self):
        return getattr(self._storage(), "mqtt_handler", None)

    def _session(self):
        mqtt = self._mqtt()
        return mqtt.polling_session(self.settings.broker) if mqtt else None

    async def _publish(self, leaf, message, session):
        mqtt = self._mqtt()
        if not mqtt or not self._config_valid() or mqtt.polling_session(self.settings.broker) != session:
            return False
        receipt = mqtt.publish_polling(self.settings.broker, leaf, message, session=session)
        if receipt is None:
            return False
        try:
            await asyncio.to_thread(receipt.wait_for_publish, timeout=5)
            return receipt.is_published() and self._session() == session
        except (RuntimeError, ValueError):
            return False

    async def _bind(self, session, now):
        if self.bound_session == session:
            return True
        self.bound_session = None
        mono = time.monotonic()
        if self.binding_session == session and mono - self.binding_attempt < 60:
            return False
        self.binding_session = session
        self.binding_attempt = mono
        message = build_pollkey(self.node_identity, self.poll_identity, origin=self.origin,
                                timestamp=now)
        if await self._publish("pollkey", message, session):
            self.bound_session = session
            return True
        return False

    async def _claim(self, session, now, mono):
        if not self.settings.community:
            return
        open_gate = self.policy.permits("", now) and mono - self.owners_at <= 1800
        cap = self.settings.capacity if open_gate else Capacity(max_slots=self.settings.capacity.max_slots)
        assigned = self.assigned if open_gate else ()
        # Excluded local seats remain reserved, but are omitted from claims.
        excluded = set(self.policy.excluded)
        excluded.update(k for k, v in self.owners.items() if v.get("excluded"))
        states = {
            k: {**self.results.get(k, {}), "key": "password" if k in assigned and "pw" in self.owners.get(k, {}) else "own"}
            for k in (*cap.local, *assigned)
        }
        for key in states:
            if key in self.safety.admin_stops:
                states[key]["state"] = "admin_stop"
        message = build_claim(
            self.node_identity, self.poll_identity, origin=self.origin,
            timestamp=now, analyzer_host=self.client.host,
            capacity=cap, assigned=assigned, community=open_gate,
            interval_minutes=self.settings.interval_minutes, target_states=states,
            excluded=excluded, policy_version=self.policy.version,
        )
        shape = (session, open_gate, tuple(
            (n["node_id"], n["requested"], n["key"],
             n["state"] if n["state"] in ("admin_stop", "login_failed") else "")
            for n in message["nodes"]
        ), message["request_slots"])
        if mono - self.claim_attempt < 60 or (
            shape == self.claim_signature and mono - self.last_claim_at < 1800
        ):
            return
        self.claim_attempt = mono
        if await self._publish("polling", message, session):
            self.claim_signature = shape
            self.last_claim_at = mono
            if self.first_claim is None and open_gate:
                self.first_claim = mono

    async def _flush(self, session):
        active = set(self.settings.capacity.local) | set(self.assigned)
        now = datetime.now(timezone.utc)
        for key, (kind, result, requested, key_kind) in list(self.outbox.items()):
            if (key not in active or key in self.safety.admin_stops
                or not self.policy.permits(key, now)
                or (now - result.sampled_at).total_seconds() > 3600):
                self.outbox.pop(key, None)
                continue
            message = build_reading(
                self.node_identity, self.poll_identity, origin=self.origin,
                timestamp=now, sampled_at=result.sampled_at, target=key,
                method="status" if kind == polling.STATUS else "telemetry",
                requested=requested, measurement=result.measurement,
                access=result.access, key=key_kind,
            )
            if not await self._publish("telemetry", message, session):
                break
            self.outbox.pop(key, None)

    async def tick(self):
        if not self._config_valid():
            self.phase = "restart_required"
            self.outbox.clear()
            return
        if not clock_synchronized():
            self.phase = "waiting_for_clock"
            return
        mono, now = time.monotonic(), datetime.now(timezone.utc)
        neighbors = self._neighbors()
        if self.client:
            if mono - self.control_attempt >= CONTROL_INTERVAL:
                self.control_attempt = mono
                try:
                    owners, policy = await self.client.refresh(community=self.settings.community)
                    if not self._config_valid():
                        return
                    self.owners, self.policy = owners, policy
                    self.owners_at = time.monotonic()
                except ValueError as exc:
                    # Explicit unknown/malformed response is a protocol failure,
                    # never a reason to continue on a previously open gate.
                    self.policy = Policy()
                    self.owners = {}
                    self.owners_at = -float("inf")
                    self.outbox.clear()
                    logger.debug("Polling protocol refresh refused: %s", type(exc).__name__)
                except Exception as exc:
                    logger.debug("Polling control refresh failed: %s", type(exc).__name__)
            mono = time.monotonic()
            age = mono - self.owners_at
            self.assigned = self.settings.capacity.allocate(
                self.owners, [k for k in neighbors if self.policy.permits(k, now)], owners_age_seconds=age,
                coordinated=self.settings.community and self.policy.permits("", now),
            )
            active = set(self.settings.capacity.local) | set(self.assigned)
            self.passwords.prune(active)
            self.exchange.prune(active)
            self.results = {k: v for k, v in self.results.items() if k in active}
            self.outbox = {k: v for k, v in self.outbox.items() if k in active}
            session = self._session()
            if self.policy.reading_format != "telemetry":
                self.bound_session = None
                self.phase = "waiting_for_policy"
                return
            if session is not None and await self._bind(session, now):
                await self._claim(session, now, mono)
                await self._flush(session)
            else:
                self.bound_session = None
            if self.settings.community and mono - self.started_at < 1260 and (
                self.first_claim is None or self.owners_at <= self.first_claim
            ):
                self.phase = "waiting_for_owners_after_claim"
                return
        else:
            age = 0
            self.assigned = ()
        # Five-minute boot hold, including standalone mode.
        if mono - self.started_at < 300:
            self.phase = "startup_hold"
            return
        held = set(self.settings.capacity.local) | set(self.assigned)
        for key in held:
            if key not in neighbors and key not in self.safety.admin_stops:
                self.results.setdefault(key, {})["state"] = "not_direct"
        self.passwords.prune(held)
        credentials = {}
        unusable = set()
        if self.client and self.bound_session is None:
            unusable.update(self.assigned)
        for key in held:
            try:
                credentials[key] = self.passwords.choose(
                    self.node_identity, key, self.owners.get(key, {}) if key in self.assigned else {},
                    now.toordinal(),
                )
            except (ValueError, RuntimeError, TypeError):
                unusable.add(key)
                self.results[key] = {"state": "login_failed", "misses": 2}
        chosen = self.scheduler.choose(
            monotonic=mono, utc_now=now, neighbors=neighbors,
            owners=self.owners if self.settings.community else {}, owners_age=age,
            policy=self.policy, coordinated=self.client is not None,
            radio_busy=self._radio_busy(), unusable=unusable, held_assignments=self.assigned,
        )
        if chosen is None:
            self.phase = "scheduled"
            return
        self.phase = "polling"
        self.active_radio = self.routes.choose(chosen, self._radio_ids(), now=time.monotonic()) if self._multi() else None
        result = None
        try:
            self.safety.mark_attempt(chosen)
            kind = (polling.STATUS if mono - self.last_status.get(chosen, -float("inf"))
                    >= self.settings.status_interval_hours * 3600 else polling.TELEMETRY)
            if kind == polling.STATUS:
                self.last_status[chosen] = mono
                self.safety.last_status[chosen] = int(time.time())
                self.safety.save()
            result = await self.exchange.run(
                bytes.fromhex(chosen), login_timestamp=self.safety.timestamp(),
                kind=kind, include_gps=self.settings.include_gps,
                passwords=credentials[chosen][0],
            )
            self.passwords.record(chosen, credentials[chosen][1], result)
            previous = self.results.get(chosen, {})
            misses = 0 if result.state == "ok" else min(255, previous.get("misses", 0) + 1)
            state = {"state": result.state, "misses": misses,
                     "last_attempt": now.isoformat(),
                     "key": "password" if credentials[chosen][1] is not None else "own"}
            if previous.get("last_ok"):
                state["last_ok"] = previous["last_ok"]
            if result.access:
                state["access"] = result.access
            if result.state == "admin_stop":
                self.admin_drill = True
                try:
                    removed = await self.exchange.revoke_admin(bytes.fromhex(chosen))
                    if removed:
                        self.safety.mark_admin_verified(chosen)
                    state["admin_removed"] = removed
                    logger.warning("Polling admin stop %s; self-removal verified=%s",
                                   chosen[:8], removed)
                finally:
                    self.admin_drill = False
            if result.measurement:
                state["measurement"] = result.measurement
                state["sampled_at"] = result.sampled_at.isoformat()
                state["last_ok"] = state["sampled_at"]
                for field in ("reply_hops", "snr"):
                    if field in result.measurement:
                        state[field] = result.measurement[field]
                if self.client and self._config_valid():
                    self.outbox[chosen] = (kind, result, chosen in self.assigned, state["key"])
            if chosen in self.safety.admin_stops:
                state["state"] = "admin_stop"
            self.results[chosen] = state
        finally:
            self.active_radio = None
            self.scheduler.finish(admin=chosen in self.safety.admin_stops,
                                  result=result, monotonic=time.monotonic())
            if chosen in self.scheduler.backoff_until:
                remaining = max(0, self.scheduler.backoff_until[chosen] - time.monotonic())
                self.safety.backoff_until[chosen] = int(time.time() + remaining)
                self.safety.save()
            self.phase = "scheduled"

    async def clear_admin_stop(self, key):
        key = node_key(key)
        if self.safety is None or self.busy or not self._config_valid():
            raise ValueError("poller not ready or busy")
        self.safety.clear_admin(key)
        self.scheduler.admin_stops.discard(key)
        self.results.pop(key, None)
        self.exchange._sessions.pop(bytes.fromhex(key), None)
        return True

    async def process_response_packet(self, packet):
        return await self.exchange.process_response_packet(packet) if self.exchange else False

    async def _loop(self):
        while not self.stopped:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.phase = "error"
                logger.warning("Native polling tick failed: %s", type(exc).__name__)
            await asyncio.sleep(10)

    def start(self):
        if self.exchange is not None and self.task is None:
            self.task = asyncio.create_task(self._loop(), name="native-polling")

    async def stop(self):
        self.stopped = True
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
            self.task = None
        self.outbox.clear()

    def status(self):
        return {
            "phase": self.phase, "enabled": self.settings.enabled,
            "experimental_tx": self.settings.experimental_tx,
            "local_targets": list(self.settings.capacity.local),
            "assigned_targets": list(self.assigned),
            "max_slots": self.settings.capacity.max_slots,
            "request_slots": (
                self.settings.capacity.free_slots(self.assigned)
                if self.settings.experimental_tx and self.settings.community
                and self.bound_session is not None
                and time.monotonic() - self.owners_at <= 1800
                and self.policy.permits("", datetime.now(timezone.utc)) else 0
            ),
            "active": self.scheduler.active,
            "active_radio": self.active_radio,
            "admin_stops": sorted(self.safety.admin_stops) if self.safety else [],
            "admin_removed": sorted(self.safety.admin_verified) if self.safety else [],
            "poll_key": self.poll_identity.get_public_key().hex() if self.poll_identity else None,
            # Do not expose raw LPP, coordinates or secrets through MQTT status.
            "results": {
                key: {
                    **{k: v for k, v in state.items() if k != "measurement"},
                    **{k: v for k, v in state.get("measurement", {}).items()
                       if k in ("battery_mv", "temperature_c", "rssi", "snr")},
                }
                for key, state in list(self.results.items())
                if key in self.settings.capacity.local or key in self.assigned
            },
        }
