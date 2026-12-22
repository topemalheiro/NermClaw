from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from claw_hermes.config import OpenClawConfig
from nermclaw.bridge import parse_dispatch_command, secure_deliver, verify_federation
from nermclaw.cli import main
from nermclaw.policy import AuditLogger, SecurityPolicy


def test_verify_federation_end_to_end(tmp_path: Path) -> None:
    report = verify_federation(tmp_path)
    assert report.ok, f"Failed checks: {[c for c in report.checks if not c.passed]}"
    names = {c.name for c in report.checks}
    assert {
        "nemoclaw_v1alpha1_config",
        "docker_hardening",
        "cross_channel_memory",
        "bus_policy_enforcement",
        "channel_delivery_guard",
        "audit_log_redaction",
    }.issubset(names)


def test_secure_deliver_blocks_secret_and_disallowed_channel(tmp_path: Path) -> None:
    audit = AuditLogger(tmp_path / "audit.jsonl")
    policy = SecurityPolicy()
    cfg = OpenClawConfig(enabled=True)

    ok_dec, ok_res = secure_deliver(cfg, policy, audit, ["discord"], "clean message", dry_run=True)
    assert ok_dec.allowed and ok_res is not None and ok_res.dry_run

    fake_token = "xoxb-" + ("1" * 24)
    sec_dec, sec_res = secure_deliver(cfg, policy, audit, ["discord"], f"oops {fake_token}", dry_run=True)
    assert not sec_dec.allowed and sec_res is None
    assert sec_dec.rule == "block_secrets"

    ch_dec, ch_res = secure_deliver(cfg, policy, audit, ["rogue"], "hi", dry_run=True)
    assert not ch_dec.allowed and ch_res is None
    assert ch_dec.rule == "allowed_channels"

    assert "1" * 24 not in audit.path.read_text(encoding="utf-8")


def test_cli_policy_generate_check_verify_and_deliver(tmp_path: Path) -> None:
    runner = CliRunner()
    out_nc = tmp_path / "nemoclaw.yaml"
    out_dc = tmp_path / "docker-compose.yml"
    audit = tmp_path / "audit.jsonl"

    r_gen = runner.invoke(
        main,
        ["policy", "generate", "-o", str(out_nc), "--compose-output", str(out_dc)],
    )
    assert r_gen.exit_code == 0, r_gen.output
    assert out_nc.exists() and out_dc.exists()

    r_chk = runner.invoke(main, ["policy", "check", str(out_nc)])
    assert r_chk.exit_code == 0, r_chk.output

    r_ver = runner.invoke(main, ["verify"])
    assert r_ver.exit_code == 0, r_ver.output

    r_ok = runner.invoke(
        main,
        ["deliver", "slack", "-m", "hello", "--dry-run", "--audit", str(audit)],
    )
    assert r_ok.exit_code == 0, r_ok.output

    r_bad = runner.invoke(
        main,
        ["deliver", "unlisted-channel", "-m", "nope", "--dry-run", "--audit", str(audit)],
    )
    assert r_bad.exit_code == 1


def test_parse_dispatch_command() -> None:
    cmd = parse_dispatch_command("/hermes summarize this PR")
    assert cmd.target == "hermes" and cmd.text == "summarize this PR" and cmd.explicit is True

    cmd2 = parse_dispatch_command("/openclaw notify #dev")
    assert cmd2.target == "openclaw" and cmd2.text == "notify #dev" and cmd2.explicit is True

    cmd3 = parse_dispatch_command("/both check CI")
    assert cmd3.target == "both" and cmd3.text == "check CI" and cmd3.explicit is True

    cmd4 = parse_dispatch_command("plain message", default_target="hermes")
    assert cmd4.target == "hermes" and cmd4.text == "plain message" and cmd4.explicit is False
