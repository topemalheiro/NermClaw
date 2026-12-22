"""NermClaw CLI — security-hardened bridge combining Hermes + OpenClaw + NemoClaw."""
from __future__ import annotations

import asyncio
import json
import logging
import shutil
import sys
from pathlib import Path

import click
import yaml

from claw_hermes import cli as ch_cli
from claw_hermes import config as config_mod
from claw_hermes import (
    github,
    hermes,
    openclaw,
)
from claw_hermes.bus import DEFAULT_HOST, DEFAULT_PORT, EventBus
from claw_hermes.event import Event
from claw_hermes.memory import SqliteMemoryBroker
from claw_hermes.skill_cli import skill_group
from nermclaw import __version__
from nermclaw.bridge import SecureEventBus, secure_deliver, verify_federation
from nermclaw.config_gen import (
    POLICY_PRESETS,
    generate_docker_compose,
    generate_nemoclaw_config,
    validate_nemoclaw_config,
    write_yaml,
)
from nermclaw.policy import (
    DEFAULT_AUDIT_PATH,
    DEFAULT_NERMCLAW_DIR,
    DEFAULT_POLICY_PATH,
    AuditLogger,
    SecurityPolicy,
    load_policy,
    save_policy,
)

DEFAULT_NEMOCLAW_CONFIG_PATH = DEFAULT_NERMCLAW_DIR / "nemoclaw.yaml"
DEFAULT_COMPOSE_PATH = DEFAULT_NERMCLAW_DIR / "docker-compose.yml"
DEFAULT_ROUTING_PATH = DEFAULT_NERMCLAW_DIR / "config.yaml"


@click.group()
@click.version_option(__version__, prog_name="nermclaw")
@click.option(
    "--config",
    "config_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="Routing config.yaml (default: ~/.nermclaw/config.yaml).",
)
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="Security policy.yaml (default: ~/.nermclaw/policy.yaml).",
)
@click.pass_context
def main(ctx: click.Context, config_path: str | None, policy_path: str | None) -> None:
    """NermClaw: Hermes + OpenClaw federation inside NemoClaw/OpenShell security boundaries."""
    ctx.ensure_object(dict)
    eff_cfg = config_path or (str(DEFAULT_ROUTING_PATH) if DEFAULT_ROUTING_PATH.exists() else None)
    ctx.obj["config_path"] = eff_cfg
    ctx.obj["config"] = config_mod.load(eff_cfg)
    ctx.obj["policy_path"] = policy_path
    ctx.obj["policy"] = load_policy(policy_path)


@main.command()
@click.option("--force", is_flag=True, help="Overwrite existing config files.")
@click.option("--inference-endpoint", default="http://172.20.0.1:8080/v1", show_default=True)
@click.option("--model", default="qwen3:4b", show_default=True)
@click.option(
    "--preset",
    type=click.Choice(POLICY_PRESETS),
    default="strict",
    show_default=True,
    help="OpenClaw outbound egress tier: strict, gateway, or permissive.",
)
@click.pass_context
def init(
    ctx: click.Context,
    force: bool,
    inference_endpoint: str,
    model: str,
    preset: str,
) -> None:
    """Write default routing, security policy, NemoClaw v1alpha1 YAML, and hardened Docker Compose."""
    targets = [
        DEFAULT_ROUTING_PATH,
        Path(ctx.obj["policy_path"]) if ctx.obj["policy_path"] else DEFAULT_POLICY_PATH,
        DEFAULT_NEMOCLAW_CONFIG_PATH,
        DEFAULT_COMPOSE_PATH,
    ]
    existing = [p for p in targets if p.exists()]
    if existing and not force:
        click.echo(
            f"Config file(s) already exist: {', '.join(str(p) for p in existing)}. Use --force to overwrite.",
            err=True,
        )
        sys.exit(1)

    cfg = config_mod.Config.default()
    pol = SecurityPolicy()
    cfg_file = config_mod.save(cfg, targets[0])
    pol_file = save_policy(pol, targets[1])
    nc_file = write_yaml(
        generate_nemoclaw_config(
            inference_endpoint=inference_endpoint,
            model=model,
            preset=preset,
            policy=pol,
        ),
        targets[2],
    )
    dc_file = write_yaml(generate_docker_compose(policy=pol), targets[3])

    click.echo(f"Initialized NermClaw in {DEFAULT_NERMCLAW_DIR}")
    click.echo(f"  routing:        {cfg_file}")
    click.echo(f"  security:       {pol_file}")
    click.echo(f"  nemoclaw yaml:  {nc_file}")
    click.echo(f"  docker compose: {dc_file}")


@main.command()
@click.pass_context
def status(ctx: click.Context) -> None:
    """Show readiness across Hermes, OpenClaw, NemoClaw/OpenShell, Docker, and GitHub."""
    cfg = ctx.obj["config"]
    pol: SecurityPolicy = ctx.obj["policy"]
    click.echo(f"nermclaw {__version__} (claw-hermes federation + NemoClaw security)")
    click.echo(f"policy:   {ctx.obj['policy_path'] or DEFAULT_POLICY_PATH}")
    click.echo(
        f"guards:   kinds={len(pol.allowed_kinds)} channels={len(pol.allowed_channels)} "
        f"block_secrets={pol.block_secrets} max_bytes={pol.max_payload_bytes}"
    )

    for tool in ("nemoclaw", "openshell", "docker"):
        found = shutil.which(tool)
        click.echo(f"{tool + ':':9} {'installed at ' + found if found else 'not installed'}")

    gh_user = github.whoami()
    click.echo(f"gh:       {'authed as @' + gh_user if gh_user else 'NOT authenticated'}")

    h = hermes.probe(cfg.hermes)
    click.echo(f"hermes:   {'installed at ' + str(h.binary_path) if h.installed else 'not installed'}")

    o = openclaw.probe(cfg.openclaw)
    click.echo(
        f"openclaw: {'reachable at ' + o.url if o.reachable else 'not reachable'}"
    )


@main.group()
def policy() -> None:
    """Generate and validate NemoClaw v1alpha1 dual-sandbox configs and policies."""


@policy.command("generate")
@click.option("--output", "-o", type=click.Path(dir_okay=False), default=str(DEFAULT_NEMOCLAW_CONFIG_PATH))
@click.option("--compose-output", type=click.Path(dir_okay=False), default=None)
@click.option("--inference-endpoint", default="http://172.20.0.1:8080/v1", show_default=True)
@click.option("--model", default="qwen3:4b", show_default=True)
@click.option(
    "--preset",
    type=click.Choice(POLICY_PRESETS),
    default="strict",
    show_default=True,
    help="OpenClaw outbound egress tier: strict, gateway, or permissive.",
)
@click.pass_context
def policy_generate(
    ctx: click.Context,
    output: str,
    compose_output: str | None,
    inference_endpoint: str,
    model: str,
    preset: str,
) -> None:
    """Generate a NemoClawConfig (nemoclaw.nvidia.com/v1alpha1) combining Hermes + OpenClaw."""
    pol: SecurityPolicy = ctx.obj["policy"]
    doc = generate_nemoclaw_config(
        inference_endpoint=inference_endpoint,
        model=model,
        preset=preset,
        policy=pol,
    )
    out = write_yaml(doc, output)
    click.echo(f"Wrote NemoClaw config to {out}")
    if compose_output:
        dc = write_yaml(generate_docker_compose(policy=pol), compose_output)
        click.echo(f"Wrote hardened Docker Compose to {dc}")


@policy.command("check")
@click.argument("file", type=click.Path(exists=True, dir_okay=False), default=str(DEFAULT_NEMOCLAW_CONFIG_PATH))
def policy_check(file: str) -> None:
    """Validate a NemoClawConfig YAML against NermClaw security invariants."""
    doc = yaml.safe_load(Path(file).read_text(encoding="utf-8")) or {}
    errors = validate_nemoclaw_config(doc)
    if errors:
        click.echo(f"FAIL {file} ({len(errors)} violation(s)):", err=True)
        for err in errors:
            click.echo(f"  - {err}", err=True)
        sys.exit(1)
    click.echo(f"PASS {file}: valid NemoClawConfig with dual-sandbox isolation")


@main.group()
def bus() -> None:
    """Policy-enforced NDJSON-over-WebSocket federation bus."""


@bus.command("serve")
@click.option("--host", default=DEFAULT_HOST, show_default=True)
@click.option("--port", default=DEFAULT_PORT, show_default=True, type=int)
@click.option("--persist/--no-persist", default=True)
@click.option("--db", "db_path", type=click.Path(dir_okay=False), default=None)
@click.option("--audit", "audit_path", type=click.Path(dir_okay=False), default=None)
@click.pass_context
def bus_serve(
    ctx: click.Context,
    host: str,
    port: int,
    persist: bool,
    db_path: str | None,
    audit_path: str | None,
) -> None:
    """Run the policy-enforced event bus server."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    policy_obj: SecurityPolicy = ctx.obj["policy"]
    audit = AuditLogger(Path(audit_path) if audit_path else DEFAULT_AUDIT_PATH)
    broker = SqliteMemoryBroker(Path(db_path) if db_path else None) if persist else None

    async def on_event(event: Event) -> None:
        click.echo(event.to_json())

    async def run() -> None:
        seb = SecureEventBus(policy=policy_obj, audit=audit, broker=broker)
        server = await seb.serve(host=host, port=port, on_event=on_event)
        click.echo(f"nermclaw.bus: listening on ws://{host}:{port} (audit={audit.path})", err=True)
        try:
            await server.serve_forever()
        finally:
            if broker is not None:
                broker.close()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        click.echo("nermclaw.bus: stopped", err=True)


@bus.command("emit")
@click.argument("kind")
@click.argument("text")
@click.option("--url", default=f"ws://{DEFAULT_HOST}:{DEFAULT_PORT}", show_default=True)
@click.option("--session-id", default="sess_nermclaw")
def bus_emit(kind: str, text: str, url: str, session_id: str) -> None:
    """Send one Event to the NermClaw event bus."""
    async def run() -> None:
        conn = await EventBus().connect(url)
        try:
            ev = Event.new(
                kind=kind,
                actor={"id": "user:cli", "channel": "cli", "handle": "nermclaw-cli"},
                session_id=session_id,
                payload={"text": text},
                trace={"origin": "cli.bus.emit"},
            )
            await conn.send(ev)
            click.echo(ev.to_json())
        finally:
            await conn.close()

    try:
        asyncio.run(run())
    except OSError as e:
        click.echo(f"nermclaw.bus: connect failed: {e}", err=True)
        sys.exit(4)


@main.command()
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def verify(as_json: bool) -> None:
    """Run end-to-end federation + security policy verification checks."""
    report = verify_federation()
    if as_json:
        click.echo(
            json.dumps(
                {
                    "ok": report.ok,
                    "checks": [c.__dict__ for c in report.checks],
                },
                indent=2,
            )
        )
    else:
        for check in report.checks:
            mark = "PASS" if check.passed else "FAIL"
            click.echo(f"[{mark}] {check.name}: {check.detail}")
    if not report.ok:
        sys.exit(1)


@main.command()
@click.argument("channels", nargs=-1, required=True)
@click.option("--message", "-m", required=True, help="Message text to send.")
@click.option("--title", default=None, help="Optional title.")
@click.option("--dry-run", is_flag=True, help="Check policy without sending HTTP POST.")
@click.option("--audit", "audit_path", type=click.Path(dir_okay=False), default=None)
@click.pass_context
def deliver(
    ctx: click.Context,
    channels: tuple[str, ...],
    message: str,
    title: str | None,
    dry_run: bool,
    audit_path: str | None,
) -> None:
    """Deliver a message via OpenClaw after NermClaw security policy & secret checks."""
    audit = AuditLogger(Path(audit_path) if audit_path else DEFAULT_AUDIT_PATH)
    decision, result = secure_deliver(
        ctx.obj["config"].openclaw,
        ctx.obj["policy"],
        audit,
        list(channels),
        message,
        title=title,
        dry_run=dry_run,
    )
    if not decision.allowed or result is None:
        click.echo(f"DENY ({decision.rule}): {decision.reason}", err=True)
        sys.exit(1)
    click.echo(
        f"OK delivered to: {', '.join(result.delivered_to)}"
        + (" [dry-run]" if result.dry_run else "")
    )
    if result.failed:
        click.echo(f"failed: {', '.join(result.failed)}", err=True)
        sys.exit(2)


# Reuse upstream claw-hermes commands directly so we don't duplicate logic.
main.add_command(ch_cli.route)
main.add_command(ch_cli.memory)
main.add_command(skill_group)
main.add_command(ch_cli.pr_fetch)
main.add_command(ch_cli.pr_review)
main.add_command(ch_cli.slop_classify)
main.add_command(ch_cli.hermes_probe)
main.add_command(ch_cli.openclaw_probe)


if __name__ == "__main__":
    main()
