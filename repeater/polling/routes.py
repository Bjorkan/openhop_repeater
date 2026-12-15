"""Full-key, per-radio direct-neighbor observations; never infer from prefixes."""

import math

from .capacity import node_key

MAX_AGE = 86400
MAX_PEERS = 2048


class DirectRoutes:
    def __init__(self):
        self._heard = {}

    def observe(self, key, radio_id, *, now, snr):
        key = node_key(key)
        if not isinstance(radio_id, str) or not radio_id or not math.isfinite(snr):
            return
        if key not in self._heard and len(self._heard) >= MAX_PEERS:
            oldest = min(self._heard, key=lambda k: max(t for t, _ in self._heard[k].values()))
            self._heard.pop(oldest)
        self._heard.setdefault(key, {})[radio_id] = (now, snr)

    def choose(self, key, radio_ids, *, now):
        allowed = set(radio_ids)
        candidates = [
            (rid, heard, snr) for rid, (heard, snr) in self._heard.get(key, {}).items()
            if rid in allowed and 0 <= now - heard < MAX_AGE
        ]
        if not candidates:
            return None
        return max(candidates, key=lambda item: (item[1], item[2], item[0]))[0]
