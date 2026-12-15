# Maintenance Report

## 2026-12-15: Thalovant build 1.0.8a1+thalovant.1

- **Why:** TCP_NODELAY on the hub's websocket sockets (upstream PR #106, not merged) for the Thalovant hub image
  (thalovant/hivemind-runtime-image, base `smartgic/hivemind-listener:alpha-20261212`). Measured on a local hub: the
  slowest 10% of a turn's replies went from 66-88 ms to 30-39 ms.
- **What:** upstream tag `1.0.8a1` plus the two commits of #106 (cherry-picked, no conflict); `version.py` adds
  `VERSION_LOCAL = "thalovant.1"`; `QUICK_FACTS.md`, `SUGGESTIONS.md` new.
- **Checked:** `tests/test_tcp_nodelay.py`, `tests/e2e/test_tcp_nodelay_e2e.py`, then the unit suite.

### Transparency Report

- **AI Model**: Claude Sonnet 5.5 (`claude-sonnet-5-5`) in Claude Code.
- **Actions Taken**: cherry-picked #106 onto 1.0.8a1, edited `version.py`, wrote these notes, built the wheel.
- **Oversight**: done for the owner's request of 2026-12-15; the patch itself is under upstream review in #106.
