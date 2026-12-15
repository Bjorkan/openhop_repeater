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

    def choose(self, *, monotonic, utc_now: datetime, neighbors, owners, owners_age,
               policy: Policy, coordinated, radio_busy=False):
        """Choose only a reachable, due target; reserve it before sending.

        The caller passes the direct-neighbor age in seconds and a fresh control
        snapshot. Coordinated mode deliberately holds on stale control data.
        Password-envelope targets are not yet supported and are skipped.
        """
        if self.active is not None or radio_busy:
            return None
        if self.last_started is not None and monotonic - self.last_started < MIN_GAP:
            return None
        if coordinated and not 0 <= owners_age <= 900:
            return None
        eligible = {node_key(k) for k, age in neighbors.items() if 0 <= age < MAX_NEIGHBOR_AGE}
        assigned = self.capacity.allocate(
            owners, eligible, owners_age_seconds=owners_age, coordinated=coordinated,
        )
        due = []
        for key in (*self.capacity.local, *assigned):
            if key not in eligible or key in self.admin_stops:
                continue
            entry = owners.get(key, {}) if coordinated else {}
            if coordinated and (
                not policy.permits(key, utc_now) or entry.get("excluded")
                or entry.get("role") in ("excluded", "paused", "disabled")
                or (key in assigned and "pw" in entry)
            ):
                continue
            # Standby is deliberately held until failover is explicitly implemented.
            if coordinated and (
                entry.get("role") == "standby"
                or (entry and not entry.get("role") and not entry.get("mine"))
            ):
                continue
            window = max(self.interval, policy.direct_s if coordinated else 3600,
                         policy.node_windows.get(key, 0) if coordinated else 0)
            if key in self.last and monotonic - self.last[key] < window:
                continue
            if coordinated and entry.get("latest_ts"):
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

    def finish(self, *, admin=False):
        if self.active is None:
            raise RuntimeError("no active poll")
        if admin:
            self.admin_stops.add(self.active)
        self.active = None
