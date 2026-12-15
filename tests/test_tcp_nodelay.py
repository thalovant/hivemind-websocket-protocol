"""The server turns Nagle's algorithm off on every websocket connection.

Tornado leaves TCP_NODELAY off for a websocket, so a small frame written
right after another waits for the peer's ACK (40 ms on Linux when the peer
delays it). `HiveMindTornadoWebSocket.open` must call ``set_nodelay(True)``
before anything is written to the client.
"""
import socket
from unittest.mock import MagicMock

from hivemind_websocket_protocol import HiveMindTornadoWebSocket


def _bare_handler():
    return object.__new__(HiveMindTornadoWebSocket)


def test_enable_nodelay_calls_tornado_set_nodelay():
    handler = _bare_handler()
    handler.set_nodelay = MagicMock()
    handler._enable_nodelay()
    handler.set_nodelay.assert_called_once_with(True)


def test_enable_nodelay_survives_a_closed_socket():
    handler = _bare_handler()
    handler.set_nodelay = MagicMock(side_effect=OSError("closed"))
    handler._enable_nodelay()  # must not raise


def test_open_enables_nodelay_before_reading_the_request():
    handler = _bare_handler()
    calls = []
    handler.set_nodelay = lambda value: calls.append(("nodelay", value))
    handler._client_ip = lambda: calls.append(("client_ip",))
    handler.get_query_argument = MagicMock(side_effect=RuntimeError("stop here"))
    try:
        handler.open()
    except RuntimeError:
        pass
    assert calls[0] == ("nodelay", True)
    assert calls[1] == ("client_ip",)
