from __future__ import annotations

import os
import stat
from pathlib import Path

from claw_hermes.event import Event
from nermclaw.policy import (
    AuditLogger,
    SecurityPolicy,
    evaluate_channel_delivery,
    evaluate_event,
    load_policy,
    save_policy,
    scrub_secrets,
)


def _fake_openai_key() -> str:
    return "sk-" + "proj-" + ("Z" * 24)


def _fake_github_token() -> str:
    return "ghp_" + ("9" * 24)


def test_scrub_secrets_redacts_common_credentials() -> None:
    sample = f"key={_fake_openai_key()} gh={_fake_github_token()} hdr=Bearer {'B' * 24}"
    redacted, rules = scrub_secrets(sample)
    assert "Z" * 24 not in redacted
    assert "9" * 24 not in redacted
    assert "B" * 24 not in redacted
    assert "openai_key" in rules
    assert "github_token" in rules
    assert "bearer_header" in rules


def test_evaluate_event_enforces_kind_origin_size_and_secrets() -> None:
    policy = SecurityPolicy(
        allowed_origins=frozenset({"openclaw", "verify"}),
        max_payload_bytes=120,
    )

    ok = Event.new(
        kind="message.inbound",
        payload={"text": "hello world"},
        trace={"origin": "openclaw.telegram"},
    )
    assert evaluate_event(policy, ok).allowed is True

    bad_kind = Event.new(
        kind="system.exec",
        payload={"text": "ls"},
        trace={"origin": "openclaw.telegram"},
    )
    dec = evaluate_event(policy, bad_kind)
    assert dec.allowed is False and dec.rule == "allowed_kinds"

    bad_origin = Event.new(
        kind="message.inbound",
        payload={"text": "hi"},
        trace={"origin": "untrusted.app"},
    )
    dec = evaluate_event(policy, bad_origin)
    assert dec.allowed is False and dec.rule == "allowed_origins"

    too_big = Event.new(
        kind="message.inbound",
        payload={"text": "x" * 200},
        trace={"origin": "openclaw.slack"},
    )
    dec = evaluate_event(policy, too_big)
    assert dec.allowed is False and dec.rule == "max_payload_bytes"

    leaked = Event.new(
        kind="message.inbound",
        payload={"text": f"token {_fake_openai_key()}"},
        trace={"origin": "verify.test"},
    )
    dec = evaluate_event(policy, leaked)
    assert dec.allowed is False and dec.rule == "block_secrets"
    assert "openai_key" in dec.redacted_findings


def test_evaluate_channel_delivery_blocks_disallowed_channel_and_secrets() -> None:
    policy = SecurityPolicy()
    assert evaluate_channel_delivery(policy, ["slack", "telegram"], "ok").allowed is True
    bad_ch = evaluate_channel_delivery(policy, ["slack", "unknown-webhook"], "ok")
    assert bad_ch.allowed is False and bad_ch.rule == "allowed_channels"
    bad_sec = evaluate_channel_delivery(policy, ["slack"], f"leak {_fake_github_token()}")
    assert bad_sec.allowed is False and bad_sec.rule == "block_secrets"


def test_policy_yaml_roundtrip_and_audit_logger_redacts(tmp_path: Path) -> None:
    pfile = tmp_path / "policy.yaml"
    pol = SecurityPolicy(
        allowed_origins=frozenset({"hermes", "openclaw"}),
        allowed_egress_hosts=("127.0.0.1", "api.telegram.org"),
        max_payload_bytes=4096,
    )
    save_policy(pol, pfile)
    loaded = load_policy(pfile)
    assert loaded.allowed_origins == frozenset({"hermes", "openclaw"})
    assert loaded.allowed_egress_hosts == ("127.0.0.1", "api.telegram.org")
    assert loaded.max_payload_bytes == 4096

    audit = AuditLogger(tmp_path / "audit.jsonl")
    secret = _fake_openai_key()
    dec = evaluate_event(
        SecurityPolicy(),
        Event.new(kind="message.inbound", payload={"text": secret}),
    )
    entry = audit.record(action="bus.inbound", decision=dec, kind="message.inbound")
    assert entry["allowed"] is False
    raw = audit.path.read_text(encoding="utf-8")
    assert "Z" * 24 not in raw
    if os.name == "posix":
        mode = stat.S_IMODE(audit.path.stat().st_mode)
        assert mode == 0o600
