import struct

import pytest

from openhop_core.protocol import LocalIdentity, Identity, CryptoUtils, polling
from openhop_core.protocol.packet import Packet
from openhop_core.protocol.constants import (
    PAYLOAD_TYPE_ANON_REQ, PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_PATH,
    PAYLOAD_TYPE_RESPONSE, ROUTE_TYPE_DIRECT,
)
from repeater.polling.exchange import DirectExchange


@pytest.mark.asyncio
async def test_real_encrypted_guest_exchange_and_cached_login(monkeypatch):
    sender, peer = LocalIdentity(), LocalIdentity()
    secret = Identity(sender.get_public_key()).calc_shared_secret(peer.get_private_key())
    sent = []
    exchange = None

    async def no_sleep(_):
        pass

    monkeypatch.setattr("repeater.polling.exchange.asyncio.sleep", no_sleep)

    async def inject(packet, **kwargs):
        kind = packet.get_payload_type()
        sent.append(kind)
        if kind == PAYLOAD_TYPE_ANON_REQ:
            body = struct.pack("<I", 777) + bytes((0, 0, 0, 1, 12, 34, 56, 78))
        elif kind == PAYLOAD_TYPE_REQ:
            plain = CryptoUtils.mac_then_decrypt(secret[:16], secret, packet.get_payload()[2:])
            body = plain[:4] + bytes.fromhex("017401a6016700a7")
        else:
            return True
        response = Packet()
        response.header = (PAYLOAD_TYPE_RESPONSE << 2) | ROUTE_TYPE_DIRECT
        response.payload = bytearray(
            bytes((sender.get_public_key()[0], peer.get_public_key()[0]))
            + CryptoUtils.encrypt_then_mac(secret[:16], secret, body)
        )
        response.payload_len = len(response.payload)
        response._rssi = -85
        response._snr = 9.25
        assert await exchange.process_response_packet(response)
        return True

    exchange = DirectExchange(sender, inject, can_send=lambda p: True)
    first = await exchange.run(peer.get_public_key(), login_timestamp=1, kind=polling.TELEMETRY)
    assert first.state == "ok" and first.access == "read_only"
    assert first.measurement["battery_mv"] == 4220
    assert sent == [PAYLOAD_TYPE_ANON_REQ, PAYLOAD_TYPE_PATH, PAYLOAD_TYPE_REQ]
    second = await exchange.run(peer.get_public_key(), login_timestamp=2, kind=polling.TELEMETRY)
    assert second.state == "ok"
    assert sent[-1] == PAYLOAD_TYPE_REQ
    assert sent.count(PAYLOAD_TYPE_ANON_REQ) == 1
