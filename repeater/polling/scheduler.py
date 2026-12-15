"""Conservative one-at-a-time polling scheduler (no radio I/O)."""

from collections import defaultdict, deque
from datetime import datetime

from .analyzer import Policy
from .capacity import Capacity, node_key

MIN_GAP = 60
MAX_NEIGHBOR_AGE = 86400


class Scheduler:
    def __init__(self, capacity: Capacity, interval=3600):
        if type(interval) is not int or not 1800 <= interval <= 86400:
            raise ValueError("invalid interval")
        self.capacity = capacity
        self.interval = interval
        self.last = {}
        self.attempts = defaultdict(deque)
        self.last_started = None
        self.active = None
        self.admin_stops = set()
        self.standby_since = {}
        self.backoff_until = {}
        self.misses = defaultdict(int)
        self.flooded = defaultdict(int)
        self.last_success = {}

    def choose(self, *, monotonic, utc_now: datetime, neighbors, owners, owners_age,
               policy: Policy, coordinated, radio_busy=False, unusable=(), held_assignments=None):
        """Choose only a reachable, due target; reserve it before sending.

        The caller passes the direct-neighbor age in seconds and a fresh control
        snapshot. Requested and standby targets hold on stale control data;
        local pollers may continue under the last valid open policy.
        Unusable credentials are excluded by the service.
        """
        if self.active is not None or radio_busy:
            return None
        if self.last_started is not None and monotonic - self.last_started < MIN_GAP:
            return None
        reachable = not coordinated or 0 <= owners_age <= 900
        eligible = {node_key(k) for k, age in neighbors.items() if 0 <= age < MAX_NEIGHBOR_AGE}
        assigned = self.capacity.allocate(
            owners, eligible, owners_age_seconds=owners_age, coordinated=coordinated,
        ) if held_assignments is None else tuple(held_assignments)
        due = []
        for key in (*self.capacity.local, *assigned):
            if (key not in eligible or key in self.admin_stops or key in unusable
                or (key in assigned and not reachable)
                or monotonic < self.backoff_until.get(key, 0)):
                continue
            entry = owners.get(key, {}) if coordinated else {}
            if coordinated and (
                not policy.permits(key, utc_now) or entry.get("excluded")
                or entry.get("role") in ("excluded", "paused", "disabled")
            ):
                continue
            window = max(self.interval, policy.direct_s if coordinated else 3600,
                         policy.node_windows.get(key, 0) if coordinated else 0)
            if coordinated and owners_age > 21600:
                window *= 2
            standby = coordinated and bool(entry) and (
                entry.get("role") == "standby"
                or (entry.get("role") not in ("polling", "independent") and not entry.get("mine"))
            )
            if standby:
                if not reachable:
                    continue
                since = self.standby_since.setdefault(key, monotonic)
                rank = entry.get("standby_rank", 1)
                rank = min(255, max(1, rank)) if type(rank) is int else 1
                window += policy.grace_s * rank
                if monotonic - since < window:
                    continue
            else:
                self.standby_since.pop(key, None)
            retry = (self.misses[key] == 1 and key in self.last_success
                     and monotonic - self.last_success[key] < 86400 and not standby)
            interval = min(window, 1200) if retry else window
            if key in self.last and monotonic - self.last[key] < interval:
                continue
            if coordinated and reachable and entry.get("latest_ts"):
                try:
                    last = datetime.fromisoformat(entry["latest_ts"].replace("Z", "+00:00"))
                    if last.tzinfo is None or (utc_now - last).total_seconds() < window:
                        continue
                except (TypeError, ValueError, AttributeError):
                    continue
            history = self.attempts[key]
            while history and monotonic - history[0] >= window:
                history.popleft()
            if len(history) >= (policy.max_requests if coordinated else 2):
                continue
            due.append(key)
        if not due:
            return None
        # Locally reserved capacity is distinct from execution order. Oldest
        # attempt first avoids starving requested targets with the same window.
        chosen = min(due, key=lambda k: (self.last.get(k, -float("inf")), k))
        self.active = chosen
        self.last_started = monotonic
        self.last[chosen] = monotonic
        self.attempts[chosen].append(monotonic)
        return chosen

    def finish(self, *, admin=False, result=None, monotonic=None):
        if self.active is None:
            raise RuntimeError("no active poll")
        if admin:
            self.admin_stops.add(self.active)
        if result is not None and monotonic is not None:
            key = self.active
            measurement = result.measurement or {}
            self.misses[key] = 0 if result.state == "ok" else self.misses[key] + 1
            if result.state == "ok":
                self.last_success[key] = monotonic
            self.flooded[key] = (self.flooded[key] + 1 if result.state == "ok"
                                 and measurement.get("reply_hops") != 0 else 0)
            if measurement.get("battery_mv") == 0 or self.flooded[key] >= 2:
                self.backoff_until[key] = monotonic + max(86400, self.interval)
        self.active = None
