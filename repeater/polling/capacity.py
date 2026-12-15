"""Local-first poll seat allocation, independent of MQTT and radio I/O."""

from dataclasses import dataclass
import re
from typing import Iterable, Mapping

_KEY = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)
_OWNERS_TTL = 1800


def node_key(value: str) -> str:
    if not isinstance(value, str) or not _KEY.fullmatch(value):
        raise ValueError("expected a full MeshCore public key")
    return value.lower()


@dataclass(frozen=True)
class Capacity:
    """One capacity pool per observer. Local targets cannot be displaced."""

    local: tuple[str, ...] = ()
    max_slots: int = 8
    offer_unused: bool = False

    def __post_init__(self):
        if type(self.max_slots) is not int or not 1 <= self.max_slots <= 8:
            raise ValueError("max_slots must be between 1 and 8")
        if type(self.offer_unused) is not bool:
            raise ValueError("offer_unused must be boolean")
        local = tuple(dict.fromkeys(node_key(key) for key in self.local))
        if len(local) > 8:
            raise ValueError("at most eight local targets")
        object.__setattr__(self, "local", local)

    @property
    def offered(self) -> int:
        return max(0, self.max_slots - len(self.local)) if self.offer_unused else 0

    def allocate(
        self,
        owners: Mapping[str, dict],
        eligible: Iterable[str],
        *,
        owners_age_seconds: float,
        coordinated: bool,
    ) -> tuple[str, ...]:
        """Select requested seats only with explicit opt-in and fresh owners.

        The caller supplies fresh direct neighbors; owners_age_seconds must
        come from monotonic time. This does not authorize an RF transmission.
        """
        if not coordinated or not self.offered or not 0 <= owners_age_seconds <= _OWNERS_TTL:
            return ()
        reachable = {node_key(key) for key in eligible}
        candidates = {}
        for raw_key, entry in owners.items():
            try:
                key = node_key(raw_key)
            except ValueError:
                continue
            if key in self.local or key not in reachable or not isinstance(entry, dict):
                continue
            if entry.get("requested") is not True or entry.get("excluded"):
                continue
            role = entry.get("role")
            if role in ("polling", "independent") or (role is None and entry.get("mine")):
                order = (0, 0, key)
            elif role == "standby" or (role is None and not entry.get("mine")):
                rank = entry.get("standby_rank", 1)
                rank = min(255, max(1, rank)) if type(rank) is int else 1
                order = (1, rank, key)
            else:
                continue
            candidates[key] = order
        return tuple(sorted(candidates, key=candidates.get)[:self.offered])

    def free_slots(self, assigned: Iterable[str]) -> int:
        used = {node_key(key) for key in assigned} - set(self.local)
        return max(0, self.offered - len(used))
