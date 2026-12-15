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
    assert open_envelope(node, TARGET, payload) == (b"hello", 1)
    with pytest.raises(ValueError):
        open_envelope(node, "bc" * 32, payload)
    with pytest.raises(ValueError):
        open_envelope(node, TARGET, dict(payload, tag="00" * 32))


def test_two_failures_latch_version_until_new_version():
    node = LocalIdentity()
    passwords = Passwords()
    entry = {"pw": envelope(node)}
    assert passwords.choose(node, TARGET, entry, 0) == ((b"hello",), 1)
    for _ in range(2):
        passwords.record(TARGET, 1, SimpleNamespace(state="login_failed"))
    with pytest.raises(ValueError):
        passwords.choose(node, TARGET, entry, 0)
    assert passwords.choose(node, TARGET, {"pw": envelope(node, version=2)}, 0)[1] == 2
    passwords.prune([])
    assert passwords.choose(node, TARGET, entry, 0)[1] == 1


def test_firmware_binary_envelope_vector():
    # observer-firmware-poll test/test_poll_pw_envelope/vectors.inc, vector 3.
    node = LocalIdentity(seed=bytes.fromhex("60cb870fe913cfa458e808f847149a473f8635b69d947818ef0050a15e852c7f00b03c89dc40c36a0db45a86a91f11adf4ffdddddede7982347286115849f185"))
    assert node.get_public_key().hex() == "88566910cdb45a74a363deec44e294ddb6f1f149d842c5fa7ff21413af1014ba"
    payload = {
        "epk": "e9c3dabedac4defda730314141535251348c25fa02d2efd320dbb4cfb2e7636e",
        "ct": "7faf294e21c580dc7468287ab981c5ba",
        "tag": "a2fb826f96bd6618270c72c6dd32a4c67ca9ff5bfba0a256c135a56eaa023f52",
        "ver": 4294967295,
    }
    assert open_envelope(node, "a4b5c914e53a48dbc02f8f01fcb35389362a585d420a9b73f3a12226c8ceeef0", payload) == (b"hi\xff", 4294967295)
