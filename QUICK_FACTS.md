# Quick Facts - hivemind-websocket-protocol (Thalovant build)

| Field | Value |
| --- | --- |
| Package | `hivemind-websocket-protocol` (module `hivemind_websocket_protocol`) |
| Version (this branch) | `1.0.8a1+thalovant.1` (`hivemind_websocket_protocol/version.py`, `VERSION_LOCAL`) |
| Base | upstream tag `1.0.8a1`, the version in `smartgic/hivemind-listener:alpha-20261212` |
| Change | upstream PR JarbasHiveMind/hivemind-websocket-protocol#106 (commits 9a643a3, 53db2d3): `HiveMindTornadoWebSocket._enable_nodelay` sets TCP_NODELAY on every accepted websocket |
| Entry point | `hivemind.network.protocol`: `hivemind-websocket-plugin` |
| Consumer | thalovant/hivemind-runtime-image `wheels/` and `private-wheels.txt` |
| Tests | `tests/test_tcp_nodelay.py`, `tests/e2e/test_tcp_nodelay_e2e.py` |
