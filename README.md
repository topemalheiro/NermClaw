# NermClaw

**Hermes Agent** (learning loop + canonical memory) + **OpenClaw** (~24 messaging channels) fused through the **`claw-hermes`** federation spine and wrapped in **NVIDIA NemoClaw / OpenShell** security boundaries.

## Why NermClaw exists

- **[NVIDIA NemoClaw](https://github.com/NVIDIA/NemoClaw)** is a *security & deployment wrapper* built on OpenShell (Landlock filesystem restrictions, non-root processes, strict egress allowlists, managed inference, mounted state). It supports **OpenClaw** and **Hermes** as *separate* sandboxes — it does not fuse their memory, event bus, or routing into one agent.
- **[`bertbertov/claw-hermes`](https://github.com/bertbertov/claw-hermes)** (MIT, preserved in `claw_hermes/`) bridges OpenClaw and Hermes into one federation spine (ULID `Event`, SQLite+FTS5 `MemoryBroker`, WebSocket `EventBus`, YAML routing, `agentskills.io` dual-runtime skills) — but ships with no sandboxing, no NemoClaw config generation, no policy guard, and no audit log.
- **NermClaw** combines both:
  1. **Dual-sandbox `NemoClawConfig` (`nemoclaw.nvidia.com/v1alpha1`)** declaring `hermes` (`nvidia.fabric.hermes`) and `openclaw` (`nvidia.fabric.openclaw`) with explicit Landlock, non-root (`10001:10001`), `include_workdir: false`, and host-scoped egress rules.
  2. **Hardened Docker Compose fallback** (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, non-root, internal `nermclaw_internal` network) for machines without `nemoclaw`/`openshell` installed yet.
  3. **Policy-enforced federation bus & delivery guard** (`nermclaw/policy.py`, `nermclaw/bridge.py`) — checks allowed `Event.kind` values, optional `trace.origin` allowlist, payload size limits, OpenClaw channel allowlists, and credential-leak scrubbing (`sk-*`, `ghp_*`, `xoxb-*`, `AKIA*`, `Bearer`, private keys, password assignments) *before* anything enters canonical memory or leaves over a channel.
  4. **Append-only redacted audit log** (`~/.nermclaw/audit.jsonl`, mode `0600`).

## Architecture

```text
Messaging Channels (Telegram, Discord, Slack, iMessage, WA, Matrix, ...)
                        |
          [OpenClaw sandbox: nvidia.fabric.openclaw]
          non-root 10001 · Landlock · scoped egress
                        |
             WS NDJSON (localhost / internal net)
                        |
          [NermClaw Guard: SecureEventBus + secure_deliver]
          allowed_kinds · allowed_channels · max_payload_bytes
          secret scrubber · append-only audit.jsonl (0600)
                        |
          [Hermes sandbox: nvidia.fabric.hermes]
          canonical SQLite + FTS5 memory · learning loop
          non-root 10001 · Landlock · inference-only egress
```

## Quickstart

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Run full pytest suite (upstream claw-hermes + NermClaw security tests)
.venv/bin/pytest

# Run live end-to-end federation + security verification
.venv/bin/nermclaw verify

# Initialize ~/.nermclaw/{config.yaml,policy.yaml,nemoclaw.yaml,docker-compose.yml}
# Presets: strict (default, inference + bus only), gateway (+Telegram/Discord/Slack), permissive (+GitHub/HF/GET-only search)
.venv/bin/nermclaw init --preset gateway --inference-endpoint http://172.20.0.1:8080/v1 --model qwen3:4b

# Check environment readiness and validate the NemoClaw YAML
.venv/bin/nermclaw status
.venv/bin/nermclaw policy check ~/.nermclaw/nemoclaw.yaml

# Run the policy-enforced event bus locally
.venv/bin/nermclaw bus serve
```

> **Local `llama-server` sizing tip:** Hermes's system prompt alone is ~11k tokens, so start `llama-server` with `--ctx-size 32768` to avoid context overflow.

## Brain-dispatch commands

`nermclaw.bridge.parse_dispatch_command()` recognizes optional leading `/hermes`, `/openclaw`, and `/both` directives (inspired by `AaronWong1999/hermesclaw`) so a single messaging channel can route prompts to either runtime or both without duplicate pollers.

All upstream `claw-hermes` commands (`route`, `memory`, `skill`, `pr-fetch`, `pr-review`, `slop-classify`, `hermes-probe`, `openclaw-probe`) remain available via both `nermclaw` and `claw-hermes`.

## Current limits

- `nermclaw/config_gen.py` generates schema-aligned `nemoclaw.nvidia.com/v1alpha1` YAML and a hardened Docker Compose fallback; actually deploying the OpenShell sandboxes requires installing `nemoclaw`/`openshell` and building or pulling `nc-fabric` images for Hermes and OpenClaw.
- The local federation core uses `claw_hermes`'s SQLite + FTS5 `SqliteMemoryBroker` until Hermes' live Honcho/FTS5 runtime is wired in.
- See [`NOTICE.md`](NOTICE.md) and [`LICENSE`](LICENSE) for MIT / Apache-2.0 attribution.
