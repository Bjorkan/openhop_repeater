"""Authenticated, RAM-only analyzer password envelopes (protocol section 7.3)."""
import hmac
import re
from dataclasses import dataclass, field

from Crypto.Cipher import AES
from openhop_core.protocol import Identity

from .capacity import node_key


def _hex(value, size):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{%d}" % (size * 2), value):
        raise ValueError("invalid password envelope")
    return bytes.fromhex(value)


def open_envelope(observer, target, envelope):
    """Decrypt using the node identity, never the separate polling key."""
    if not isinstance(envelope, dict):
        raise ValueError("invalid password envelope")
    epk = _hex(envelope.get("epk"), 32)
    ct = _hex(envelope.get("ct"), 16)
    tag = _hex(envelope.get("tag"), 32)
    ver = envelope.get("ver", 0)
    if type(ver) is not int or not 0 <= ver <= 0xffffffff:
        raise ValueError("invalid password version")
    secret = Identity(epk).calc_shared_secret(observer.get_private_key())
    if not any(secret):
        raise ValueError("invalid password exchange key")
    info = (
        "beacon-poll-pw/v1|" + observer.get_public_key().hex() + "|"
        + node_key(target) + "|" + epk.hex() + "|" + str(ver)
    ).encode()
    key = hmac.digest(secret, info, "sha256")
    if not hmac.compare_digest(hmac.digest(key[16:], ct, "sha256"), tag):
        raise ValueError("invalid password authentication")
    raw = AES.new(key[:16], AES.MODE_ECB).decrypt(ct)
    password, sep, padding = raw.partition(b"\x00")
    if not sep or not 1 <= len(password) <= 15 or any(padding):
        raise ValueError("invalid password plaintext")
    return password, ver


@dataclass
class Passwords:
    """Track failed versions only while a requested seat is held."""
    failed: dict = field(default_factory=dict)
    learned: dict = field(default_factory=dict)
    guest_misses: dict = field(default_factory=dict)

    def prune(self, held):
        held = set(held)
        self.failed = {k: v for k, v in self.failed.items() if k in held}
        self.learned = {k: v for k, v in self.learned.items() if k in held}
        self.guest_misses = {k: v for k, v in self.guest_misses.items() if k in held}

    def choose(self, observer, target, entry, day):
        if "pw" in entry:
            password, version = open_envelope(observer, target, entry["pw"])
            versions = self.failed.get(target, {})
            if versions.get(version, 0) >= 2 or (version not in versions and len(versions) >= 64):
                raise ValueError("password version is latched")
            return (password,), version
        if target in self.learned:
            return (self.learned[target],), None
        if self.guest_misses.get(target, 0) >= 2:
            return (("",) if day % 2 == 0 else ("hello",)), None
        return ("", "hello"), None

    def record(self, target, version, result):
        if result.state == "admin_stop":
            self.learned.pop(target, None)
        elif version is not None:
            versions = self.failed.setdefault(target, {})
            if version not in versions and len(versions) >= 64:
                # Refuse further versions rather than forget a previously latched one.
                versions[version] = 2
                return
            if result.state == "login_failed":
                versions[version] = min(2, versions.get(version, 0) + 1)
            else:
                versions.pop(version, None)
        elif result.state == "login_failed":
            self.guest_misses[target] = self.guest_misses.get(target, 0) + 1
            self.learned.pop(target, None)
        elif result.access is not None and result.password in ("", "hello"):
            self.learned[target] = result.password
            self.guest_misses.pop(target, None)
