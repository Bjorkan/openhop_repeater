from concurrent.futures import Future
from types import SimpleNamespace
from unittest.mock import Mock, AsyncMock

import cherrypy
import pytest

from repeater.web.api_endpoints import APIEndpoints


@pytest.mark.parametrize("auth_type,confirm,allowed", [
    ("api_token", True, False), ("jwt_query", True, False),
    ("jwt", False, False), ("jwt", True, True),
])
def test_admin_stop_acknowledgement_is_owner_only(monkeypatch, auth_type, confirm, allowed):
    key = "aa" * 32
    service = SimpleNamespace(clear_admin_stop=AsyncMock(return_value=True))
    endpoint = APIEndpoints.__new__(APIEndpoints)
    endpoint.daemon_instance = SimpleNamespace(polling_service=service)
    endpoint.event_loop = object()
    endpoint._set_cors_headers = Mock()
    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(
        method="POST", user={"auth_type": auth_type}, params={},
        headers={"Authorization": "Bearer synthetic"} if auth_type == "jwt" else {},
        json={"public_key": key, "confirm": confirm},
    ))
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(status=200, headers={}))
    def submit(coro, loop):
        coro.close()
        result = Future()
        result.set_result(True)
        return result
    scheduled = Mock(side_effect=submit)
    monkeypatch.setattr("repeater.web.api_endpoints.asyncio.run_coroutine_threadsafe", scheduled)
    response = endpoint.polling_clear_admin_stop()
    assert response["success"] is allowed
    assert scheduled.call_count == int(allowed)
