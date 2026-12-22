"""Security policy engine, secret scrubber, and append-only audit logger for NermClaw.

Enforces NemoClaw/OpenShell-style least-privilege boundaries on the Python
federation layer (event bus, canonical memory broker, and OpenClaw channel
delivery), complementing OS-level Landlock/Seccomp/network policies when running
inside OpenShell or hardened Docker.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from claw_hermes.event import KNOWN_KINDS, Event

DEFAULT_NERMCLAW_DIR = Path(os.path.expanduser("~/.nermclaw"))
DEFAULT_POLICY_PATH = DEFAULT_NERMCLAW_DIR / "policy.yaml"
DEFAULT_AUDIT_PATH = DEFAULT_NERMCLAW_DIR / "audit.jsonl"

DEFAULT_ALLOWED_CHANNELS: frozenset[str] = frozenset({
    "cli",
    "telegram",
    "discord",
    "slack",
    "matrix",
    "signal",
    "imessage",
    "whatsapp",
    "email",
})

DEFAULT_READ_ONLY_PATHS: tuple[str, ...] = (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc",
    "/app",
    "/opt",
    "/proc",
)

DEFAULT_HERMES_RW_PATHS: tuple[str, ...] = (
    "/sandbox",
    "/tmp",
    "/dev/null",
    "/dev/urandom",
    "/state/hermes",
)

DEFAULT_OPENCLAW_RW_PATHS: tuple[str, ...] = (
    "/sandbox",
    "/tmp",
    "/dev/null",
    "/dev/urandom",
    "/state/openclaw",
)

# Patterns matched against serialized payloads/messages to prevent credential leaks
# into canonical memory or outbound messaging channels.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("bearer_header", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    (
        "password_assignment",
        re.compile(r"(?i)\b(?:password|passwd|api_key|secret_key)\s*[:=]\s*['\"]?[^\s'\"]{8,}"),
    ),
)


def scrub_secrets(text: str) -> tuple[str, list[str]]:
    """Replace recognized secret patterns with redaction placeholders.

    Returns ``(redacted_text, matched_rule_names)`` without ever returning raw secrets.
    """
    matched: list[str] = []
    redacted = text
    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(redacted):
            matched.append(name)
            redacted = pattern.sub(f"[REDACTED:{name}]", redacted)
    return redacted, matched


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class SecurityPolicy:
    """Least-privilege policy shared across bus, memory, delivery, and sandbox configs."""

    allowed_kinds: frozenset[str] = field(default_factory=lambda: frozenset(KNOWN_KINDS))
    allowed_channels: frozenset[str] = field(default_factory=lambda: frozenset(DEFAULT_ALLOWED_CHANNELS))
    allowed_origins: frozenset[str] | None = None
    allowed_egress_hosts: tuple[str, ...] = ("127.0.0.1", "localhost")
    max_payload_bytes: int = 65_536
    block_secrets: bool = True
    hermes_only_memory: bool = True
    run_as_user: str = "10001"
    run_as_group: str = "10001"
    landlock_compatibility: str = "best_effort"
    read_only_paths: tuple[str, ...] = DEFAULT_READ_ONLY_PATHS
    hermes_rw_paths: tuple[str, ...] = DEFAULT_HERMES_RW_PATHS
    openclaw_rw_paths: tuple[str, ...] = DEFAULT_OPENCLAW_RW_PATHS

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_kinds": sorted(self.allowed_kinds),
            "allowed_channels": sorted(self.allowed_channels),
            "allowed_origins": sorted(self.allowed_origins) if self.allowed_origins is not None else None,
            "allowed_egress_hosts": list(self.allowed_egress_hosts),
            "max_payload_bytes": self.max_payload_bytes,
            "block_secrets": self.block_secrets,
            "hermes_only_memory": self.hermes_only_memory,
            "sandbox": {
                "run_as_user": self.run_as_user,
                "run_as_group": self.run_as_group,
                "landlock_compatibility": self.landlock_compatibility,
                "read_only_paths": list(self.read_only_paths),
                "hermes_rw_paths": list(self.hermes_rw_paths),
                "openclaw_rw_paths": list(self.openclaw_rw_paths),
            },
        }


def load_policy(path: Path | str | None = None) -> SecurityPolicy:
    p = Path(path) if path else DEFAULT_POLICY_PATH
    if not p.exists():
        return SecurityPolicy()
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise TypeError(f"Policy file {p} must be a YAML mapping")
    sandbox = raw.get("sandbox") or {}
    if not isinstance(sandbox, dict):
        raise TypeError(f"Policy 'sandbox' section in {p} must be a YAML mapping")
    origins_raw = raw.get("allowed_origins")
    return SecurityPolicy(
        allowed_kinds=frozenset(raw.get("allowed_kinds", KNOWN_KINDS)),
        allowed_channels=frozenset(raw.get("allowed_channels", DEFAULT_ALLOWED_CHANNELS)),
        allowed_origins=frozenset(origins_raw) if origins_raw is not None else None,
        allowed_egress_hosts=tuple(raw.get("allowed_egress_hosts", ("127.0.0.1", "localhost"))),
        max_payload_bytes=int(raw.get("max_payload_bytes", 65_536)),
        block_secrets=bool(raw.get("block_secrets", True)),
        hermes_only_memory=bool(raw.get("hermes_only_memory", True)),
        run_as_user=str(sandbox.get("run_as_user", "10001")),
        run_as_group=str(sandbox.get("run_as_group", "10001")),
        landlock_compatibility=str(sandbox.get("landlock_compatibility", "best_effort")),
        read_only_paths=tuple(sandbox.get("read_only_paths", DEFAULT_READ_ONLY_PATHS)),
        hermes_rw_paths=tuple(sandbox.get("hermes_rw_paths", DEFAULT_HERMES_RW_PATHS)),
        openclaw_rw_paths=tuple(sandbox.get("openclaw_rw_paths", DEFAULT_OPENCLAW_RW_PATHS)),
    )


def save_policy(policy: SecurityPolicy, path: Path | str | None = None) -> Path:
    p = Path(path) if path else DEFAULT_POLICY_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(policy.to_dict(), sort_keys=False), encoding="utf-8")
    return p


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    rule: str
    reason: str
    redacted_findings: tuple[str, ...] = ()


def evaluate_event(policy: SecurityPolicy, event: Event) -> PolicyDecision:
    """Evaluate an inbound federation Event against the NermClaw security policy."""
    if event.kind not in policy.allowed_kinds:
        return PolicyDecision(
            allowed=False,
            rule="allowed_kinds",
            reason=f"Event kind '{event.kind}' is not in allowed_kinds",
        )

    if policy.allowed_origins is not None:
        origin = str((event.trace or {}).get("origin", ""))
        if not any(origin == allowed or origin.startswith(f"{allowed}.") for allowed in policy.allowed_origins):
            return PolicyDecision(
                allowed=False,
                rule="allowed_origins",
                reason=f"Event origin '{origin or '(missing)'}' is not allowed",
            )

    raw_payload = json.dumps(event.payload, separators=(",", ":"), ensure_ascii=False)
    payload_bytes = len(raw_payload.encode("utf-8"))
    if payload_bytes > policy.max_payload_bytes:
        return PolicyDecision(
            allowed=False,
            rule="max_payload_bytes",
            reason=f"Payload size {payload_bytes} bytes exceeds limit {policy.max_payload_bytes}",
        )

    if policy.block_secrets:
        _, findings = scrub_secrets(raw_payload)
        if findings:
            return PolicyDecision(
                allowed=False,
                rule="block_secrets",
                reason=f"Blocked potential secret(s): {', '.join(findings)}",
                redacted_findings=tuple(findings),
            )

    return PolicyDecision(
        allowed=True,
        rule="allow",
        reason="Passed all security policy checks",
    )


def evaluate_channel_delivery(
    policy: SecurityPolicy,
    channels: list[str],
    message: str,
) -> PolicyDecision:
    """Validate an outbound OpenClaw channel delivery before any HTTP POST occurs."""
    disallowed = [ch for ch in channels if ch not in policy.allowed_channels]
    if disallowed:
        return PolicyDecision(
            allowed=False,
            rule="allowed_channels",
            reason=f"Disallowed channel(s): {', '.join(disallowed)}",
        )

    msg_bytes = len(message.encode("utf-8"))
    if msg_bytes > policy.max_payload_bytes:
        return PolicyDecision(
            allowed=False,
            rule="max_payload_bytes",
            reason=f"Message size {msg_bytes} bytes exceeds limit {policy.max_payload_bytes}",
        )

    if policy.block_secrets:
        _, findings = scrub_secrets(message)
        if findings:
            return PolicyDecision(
                allowed=False,
                rule="block_secrets",
                reason=f"Blocked outbound secret(s): {', '.join(findings)}",
                redacted_findings=tuple(findings),
            )

    return PolicyDecision(
        allowed=True,
        rule="allow",
        reason="Outbound delivery permitted",
    )


class AuditLogger:
    """Append-only JSONL security audit logger (owner-readable mode 0600 on Unix)."""

    def __init__(self, path: Path | str | None = None) -> None:
        self._path = Path(path) if path else DEFAULT_AUDIT_PATH

    @property
    def path(self) -> Path:
        return self._path

    def record(
        self,
        *,
        action: str,
        decision: PolicyDecision,
        event_id: str = "",
        kind: str = "",
        origin: str = "",
        session_id: str = "",
        channels: list[str] | None = None,
    ) -> dict[str, Any]:
        safe_reason, _ = scrub_secrets(decision.reason)
        entry: dict[str, Any] = {
            "ts": _utc_now_iso(),
            "action": action,
            "allowed": decision.allowed,
            "rule": decision.rule,
            "reason": safe_reason,
            "event_id": event_id,
            "kind": kind,
            "origin": origin,
            "session_id": session_id,
        }
        if channels is not None:
            entry["channels"] = list(channels)
        if decision.redacted_findings:
            entry["findings"] = list(decision.redacted_findings)

        self._path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
        fd = os.open(str(self._path), flags, 0o600)
        try:
            os.write(fd, (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return entry

    def read_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        lines = [line for line in self._path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return [json.loads(line) for line in lines[-limit:]]


__all__ = [
    "DEFAULT_ALLOWED_CHANNELS",
    "DEFAULT_AUDIT_PATH",
    "DEFAULT_NERMCLAW_DIR",
    "DEFAULT_POLICY_PATH",
    "AuditLogger",
    "PolicyDecision",
    "SecurityPolicy",
    "evaluate_channel_delivery",
    "evaluate_event",
    "load_policy",
    "save_policy",
    "scrub_secrets",
]
