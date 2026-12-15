import hmac
from types import SimpleNamespace

import pytest
from Crypto.Cipher import AES
from openhop_core.protocol import LocalIdentity, Identity
from repeater.polling.passwords import open_envelope, Passwords

TARGET = "ab" * 32


def envelope(observer, password=b"hello", version=1):
    peer = LocalIdentity()
    secret = Identity(observer.get_public_key()).calc_shared_secret(peer.get_private_key())
    epk = peer.get_public_key().hex()
    info = f"beacon-poll-pw/v1|{observer.get_public_key().hex()}|{TARGET}|{epk}|{version}"
    key = hmac.digest(secret, info.encode(), "sha256")
    ct = AES.new(key[:16], AES.MODE_ECB).encrypt(password.ljust(16, b"\0"))
    return {"epk": epk, "ct": ct.hex(), "tag": hmac.digest(key[16:], ct, "sha256").hex(), "ver": version}


def test_envelope_authenticated_and_target_bound():
    node = LocalIdentity()
    payload = envelope(node)
    assert open_envelope(node, TARGET, payload) == ("hello", 1)
    with pytest.raises(ValueError):
        open_envelope(node, "bc" * 32, payload)
    with pytest.raises(ValueError):
        open_envelope(node, TARGET, dict(payload, tag="00" * 32))


def test_two_failures_latch_version_until_new_version():
    node = LocalIdentity()
    passwords = Passwords()
    entry = {"pw": envelope(node)}
    assert passwords.choose(node, TARGET, entry, 0) == (("hello",), 1)
    for _ in range(2):
        passwords.record(TARGET, 1, SimpleNamespace(state="login_failed"))
    with pytest.raises(ValueError):
        passwords.choose(node, TARGET, entry, 0)
    assert passwords.choose(node, TARGET, {"pw": envelope(node, version=2)}, 0)[1] == 2
    passwords.prune([])
    assert passwords.choose(node, TARGET, entry, 0)[1] == 1
