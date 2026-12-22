# Third-Party Notices

**NermClaw** builds directly on the following open-source projects:

- **`bertbertov/claw-hermes`** (MIT License) — Upstream federation spine (`claw_hermes/`), including unified `Event`, `MemoryBroker` / `SqliteMemoryBroker`, `EventBus`, routing config, `slop-classify`, and dual-runtime `agentskills.io` manifest tooling. Copyright (c) Albert Kamalov. See `LICENSE`.
- **`TheAiSingularity/hermesclaw`** (MIT License) — Policy preset tiers (`strict`, `gateway`, `permissive`), binary-scoped OpenShell endpoint patterns (Telegram, Discord, Slack, GitHub, HuggingFace, GET-only DuckDuckGo search), and local `llama-server` sizing guidance (`--ctx-size 32768`).
- **`AaronWong1999/hermesclaw`** (MIT License) — Design inspiration for explicit single-channel runtime-switching commands (`/hermes`, `/openclaw`, `/both`).
- **`NVIDIA/NemoClaw`** (Apache-2.0 License) — NermClaw does not vendor NVIDIA's Rust crates or images; `nermclaw/config_gen.py` emits YAML aligned with the public `nemoclaw.nvidia.com/v1alpha1` Agent Configs schema (`nvidia.fabric.hermes`, `nvidia.fabric.openclaw`, explicit OpenShell filesystem/Landlock/network policies).
- **`NousResearch/hermes-agent`** — Canonical learning loop, FTS5 memory, and Honcho user modeling target runtime.
- **`openclaw/openclaw`** — Multi-channel messaging gateway target runtime.
