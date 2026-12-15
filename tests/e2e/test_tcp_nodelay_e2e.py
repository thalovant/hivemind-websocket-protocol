"""On a real Tornado server the accepted socket has TCP_NODELAY set."""
import os
import socket
import tempfile
import time

from hivemind_bus_client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from json_database import JsonStorage

from hivemind_websocket_protocol import HiveMindTornadoWebSocket


def test_accepted_websocket_socket_has_tcp_nodelay(tornado_server, monkeypatch):
    seen = []
    original_open = HiveMindTornadoWebSocket.open

    def recording_open(self):
        result = original_open(self)
        sock = self.ws_connection.stream.socket
        seen.append(sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))
        return result

    monkeypatch.setattr(HiveMindTornadoWebSocket, "open", recording_open)
    identity_dir = tempfile.mkdtemp(prefix="hm-ws-nodelay-")
    client = HiveMessageBusClient(
        key=tornado_server.api_key,
        password=tornado_server.password,
        host=tornado_server.host,
        port=tornado_server.port,
        useragent="nodelay",
        identity=NodeIdentity(identity_file=JsonStorage(os.path.join(identity_dir, "id.json"))),
        self_signed=False,
        compress=False,
        binarize=False,
    )
    try:
        # bound the handshake retries: without a limit a failed transport
        # retries forever and the deadline below is never reached
        client.connect(handshake_max_retries=2)
        deadline = time.monotonic() + 3
        while not seen and time.monotonic() < deadline:
            time.sleep(0.05)
        assert seen, "the server never opened the connection"
        assert seen[0] != 0, "TCP_NODELAY is off on the accepted socket"
    finally:
        client.close()
