# Third-Party Notices

**NermClaw** builds directly on the following open-source projects:

- **`bertbertov/claw-hermes`** (MIT License) — Upstream federation spine (`claw_hermes/`), including unified `Event`, `MemoryBroker` / `SqliteMemoryBroker`, `EventBus`, routing config, `slop-classify`, and dual-runtime `agentskills.io` manifest tooling. Copyright (c) Albert Kamalov. See `LICENSE`.
- **`NVIDIA/NemoClaw`** (Apache-2.0 License) — NermClaw does not vendor NVIDIA's Rust crates or images; `nermclaw/config_gen.py` emits YAML aligned with the public `nemoclaw.nvidia.com/v1alpha1` Agent Configs schema (`nvidia.fabric.hermes`, `nvidia.fabric.openclaw`, explicit OpenShell filesystem/Landlock/network policies).
- **`NousResearch/hermes-agent`** — Canonical learning loop, FTS5 memory, and Honcho user modeling target runtime.
- **`openclaw/openclaw`** — Multi-channel messaging gateway target runtime.
