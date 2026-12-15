"""Durable polling safety state. No requested targets or passwords are saved."""

import json
import os
import tempfile
import time
import stat
from pathlib import Path

from .capacity import node_key


class SafetyState:
    def __init__(self, path):
        self.path = Path(path)
        self.failed = False
        self.high_water = 0
        self.admin_stops = set()
        self.recent = {}
        self.last_attempt = {}
        self.last_status = {}
        self.backoff_until = {}
        self.admin_verified = set()
        if self.path.exists() or self.path.is_symlink():
            info = self.path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 2_000_000:
                raise ValueError("polling safety state must be private")
            data = json.loads(self.path.read_text())
            if data["version"] != 1:
                raise ValueError("unknown polling safety state")
            self.high_water = data["high_water"]
            if type(self.high_water) is not int or not 0 <= self.high_water <= 0xffffffff:
                raise ValueError("invalid polling timestamp")
            self.admin_stops = {node_key(k) for k in data["admin_stops"]}
            self.recent = {
                node_key(k): self._tags(v) for k, v in data["recent"].items()
            }
            self.last_attempt = {
                node_key(k): self._epoch(v) for k, v in data["last_attempt"].items()
            }
            self.last_status = {node_key(k): self._epoch(v) for k, v in data.get("last_status", {}).items()}
            self.backoff_until = {node_key(k): self._epoch(v) for k, v in data.get("backoff_until", {}).items()}
            self.admin_verified = {node_key(k) for k in data.get("admin_verified", [])} & self.admin_stops

    @staticmethod
    def _tags(values):
        if not isinstance(values, list) or len(values) > 16 or any(
            type(v) is not int or not 0 <= v <= 0xffffffff for v in values
        ):
            raise ValueError("invalid recent polling tags")
        return values

    @staticmethod
    def _epoch(value):
        if type(value) is not int or not 0 <= value <= 0xffffffff:
            raise ValueError("invalid poll attempt time")
        return value

    def save(self):
        if self.failed:
            raise RuntimeError("polling safety storage previously failed")
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        name = None
        try:
            fd, name = tempfile.mkstemp(prefix=".poll-state-", dir=self.path.parent)
            with os.fdopen(fd, "w") as handle:
                json.dump({
                    "version": 1,
                    "high_water": self.high_water,
                    "admin_stops": sorted(self.admin_stops),
                    "recent": self.recent,
                    "last_attempt": self.last_attempt,
                    "last_status": self.last_status,
                    "backoff_until": self.backoff_until,
                    "admin_verified": sorted(self.admin_verified),
                }, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(name, self.path)
            name = None
            fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except Exception:
            self.failed = True
            raise
        finally:
            if name is not None:
                os.unlink(name)

    def timestamp(self, target=None, *, request=False):
        now = int(time.time())
        if now < 1704067200 or self.high_water > now + 300:
            raise ValueError("polling clock is not plausible")
        self.high_water = max(now, self.high_water + 1)
        if self.high_water > 0xffffffff:
            raise ValueError("polling timestamp overflow")
        if request:
            key = node_key(target)
            self.recent[key] = (self.recent.get(key, []) + [self.high_water])[-16:]
        self.save()
        return self.high_water

    def mark_attempt(self, target):
        self.last_attempt[node_key(target)] = int(time.time())
        self.save()

    def stop_admin(self, target):
        self.admin_stops.add(node_key(target))
        self.save()



    def mark_admin_verified(self, target):
        key = node_key(target)
        if key not in self.admin_stops:
            raise ValueError("target is not admin-stopped")
        self.admin_verified.add(key)
        self.save()



    def clear_admin(self, target):
        key = node_key(target)
        if key not in self.admin_stops:
            raise ValueError("target is not admin-stopped")
        self.admin_stops.remove(key)
        self.admin_verified.discard(key)
        self.save()
