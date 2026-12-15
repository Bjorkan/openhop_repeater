import asyncio
from unittest.mock import AsyncMock

import pytest

from openhop_core.protocol import LocalIdentity, polling
from repeater.polling.exchange import DirectExchange


@pytest.mark.asyncio
async def test_admin_reply_never_sends_request(monkeypatch):
    sender = LocalIdentity()
    target = LocalIdentity().get_public_key()
    exchange = None

    async def inject(packet, **kwargs):
        assert await exchange.process_response_packet(object())
        return True

    exchange = DirectExchange(sender, AsyncMock(side_effect=inject), can_send=lambda p: True)
    monkeypatch.setattr(polling, "decode_reply", lambda *args: (1, bytes((0, 0, 1, 0))))
    result = await exchange.run(target, login_timestamp=1, kind=polling.STATUS)
    assert result.state == "admin_stop"
    assert exchange.injector.await_count == 1
    assert exchange._pending is None


@pytest.mark.asyncio
async def test_no_send_without_airtime():
    exchange = DirectExchange(LocalIdentity(), AsyncMock(), can_send=lambda p: False)
    result = await exchange.run(
        LocalIdentity().get_public_key(), login_timestamp=1, kind=polling.STATUS
    )
    assert result.state == "login_failed"
    exchange.injector.assert_not_awaited()


@pytest.mark.asyncio
async def test_cancellation_clears_pending():
    started = asyncio.Event()

    async def inject(packet, **kwargs):
        started.set()
        await asyncio.Event().wait()

    exchange = DirectExchange(LocalIdentity(), inject, can_send=lambda p: True)
    task = asyncio.create_task(exchange.run(
        LocalIdentity().get_public_key(), login_timestamp=1, kind=polling.STATUS
    ))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert exchange._pending is None
