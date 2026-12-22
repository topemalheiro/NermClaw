"""Generator and validator for NVIDIA NemoClaw (v1alpha1) and hardened Docker Compose configs.

Models NermClaw as two isolated OpenShell sandboxes:
  - `hermes`   (`nvidia.fabric.hermes`)   — canonical memory, RL loop, skill synthesis
  - `openclaw` (`nvidia.fabric.openclaw`) — multi-channel gateway (Telegram/Discord/Slack/...)

Connected only through the policy-enforced NermClaw federation bus, with
explicit Landlock, non-root, and host-scoped egress rules.
"""
from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from nermclaw.policy import SecurityPolicy

NEMOCLAW_API_VERSION = "nemoclaw.nvidia.com/v1alpha1"
NEMOCLAW_KIND = "NemoClawConfig"
POLICY_PRESETS = ("strict", "gateway", "permissive")

_HERMES_BINARIES = [{"path": "/usr/local/bin/hermes"}]
_OPENCLAW_BINARIES = [{"path": "/usr/local/bin/node"}]


def _preset_channel_policies(preset: str) -> dict[str, dict[str, Any]]:
    """Build real host- and binary-scoped OpenShell network policies for OpenClaw.

    Adapted from MIT-licensed TheAiSingularity/hermesclaw policy presets, with
    messaging egress bound strictly to OpenClaw (`/usr/local/bin/node`) so
    Hermes stays isolated to inference + the federation bus.
    """
    if preset == "strict":
        return {}

    policies: dict[str, dict[str, Any]] = {
        "telegram": {
            "name": "telegram",
            "endpoints": [
                {
                    "host": "api.telegram.org",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [
                        {"allow": {"method": "GET", "path": "/**"}},
                        {"allow": {"method": "POST", "path": "/**"}},
                    ],
                }
            ],
            "binaries": _OPENCLAW_BINARIES,
        },
        "discord": {
            "name": "discord",
            "endpoints": [
                {
                    "host": "discord.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [
                        {"allow": {"method": "GET", "path": "/**"}},
                        {"allow": {"method": "POST", "path": "/**"}},
                        {"allow": {"method": "PUT", "path": "/**"}},
                        {"allow": {"method": "PATCH", "path": "/**"}},
                        {"allow": {"method": "DELETE", "path": "/**"}},
                    ],
                },
                {"host": "gateway.discord.gg", "port": 443, "access": "full"},
                {
                    "host": "cdn.discordapp.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [{"allow": {"method": "GET", "path": "/**"}}],
                },
                {
                    "host": "media.discordapp.net",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [{"allow": {"method": "GET", "path": "/**"}}],
                },
            ],
            "binaries": _OPENCLAW_BINARIES,
        },
        "slack": {
            "name": "slack",
            "endpoints": [
                {
                    "host": "slack.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [
                        {"allow": {"method": "GET", "path": "/**"}},
                        {"allow": {"method": "POST", "path": "/**"}},
                    ],
                },
                {
                    "host": "api.slack.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [
                        {"allow": {"method": "GET", "path": "/**"}},
                        {"allow": {"method": "POST", "path": "/**"}},
                    ],
                },
                {
                    "host": "hooks.slack.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [
                        {"allow": {"method": "GET", "path": "/**"}},
                        {"allow": {"method": "POST", "path": "/**"}},
                    ],
                },
                {"host": "wss-primary.slack.com", "port": 443, "access": "full"},
                {"host": "wss-backup.slack.com", "port": 443, "access": "full"},
            ],
            "binaries": _OPENCLAW_BINARIES,
        },
    }

    if preset == "permissive":
        policies["github"] = {
            "name": "github",
            "endpoints": [
                {
                    "host": "github.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [
                        {"allow": {"method": "GET", "path": "/**"}},
                        {"allow": {"method": "POST", "path": "/**"}},
                    ],
                },
                {
                    "host": "api.github.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [
                        {"allow": {"method": "GET", "path": "/**"}},
                        {"allow": {"method": "POST", "path": "/**"}},
                        {"allow": {"method": "PUT", "path": "/**"}},
                        {"allow": {"method": "PATCH", "path": "/**"}},
                        {"allow": {"method": "DELETE", "path": "/**"}},
                    ],
                },
                {
                    "host": "raw.githubusercontent.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [{"allow": {"method": "GET", "path": "/**"}}],
                },
            ],
            "binaries": _OPENCLAW_BINARIES,
        }
        policies["huggingface"] = {
            "name": "huggingface",
            "endpoints": [
                {
                    "host": "huggingface.co",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [
                        {"allow": {"method": "GET", "path": "/**"}},
                        {"allow": {"method": "POST", "path": "/**"}},
                    ],
                },
                {
                    "host": "cdn-lfs.huggingface.co",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [{"allow": {"method": "GET", "path": "/**"}}],
                },
            ],
            "binaries": _OPENCLAW_BINARIES,
        }
        # GET-only web search prevents using search queries as a POST exfiltration sink.
        policies["web_search"] = {
            "name": "web_search",
            "endpoints": [
                {
                    "host": "html.duckduckgo.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [{"allow": {"method": "GET", "path": "/**"}}],
                },
                {
                    "host": "api.duckduckgo.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "tls": "terminate",
                    "rules": [{"allow": {"method": "GET", "path": "/**"}}],
                },
            ],
            "binaries": _OPENCLAW_BINARIES,
        }

    return policies


def _host_port(url: str, default_port: int) -> tuple[str, int]:
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else default_port)
    return host, port


def _build_explicit_policy(
    *,
    policy: SecurityPolicy,
    rw_paths: tuple[str, ...],
    endpoints: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    return {
        "explicit": {
            "version": 1,
            "filesystem_policy": {
                "include_workdir": False,
                "read_only": list(policy.read_only_paths),
                "read_write": list(rw_paths),
            },
            "landlock": {
                "compatibility": policy.landlock_compatibility,
            },
            "process": {
                "run_as_user": policy.run_as_user,
                "run_as_group": policy.run_as_group,
            },
            "network_policies": endpoints,
        }
    }


def generate_nemoclaw_config(
    *,
    name: str = "nermclaw",
    deployment_uid: str | None = None,
    gateway_endpoint: str = "http://127.0.0.1:17681",
    inference_endpoint: str = "http://172.20.0.1:8080/v1",
    model: str = "qwen3:4b",
    hermes_image: str = "nc-fabric-hermes:local",
    openclaw_image: str = "nc-fabric-openclaw:local",
    bus_host: str = "172.20.0.1",
    bus_port: int = 18790,
    preset: str = "strict",
    policy: SecurityPolicy | None = None,
) -> dict[str, Any]:
    """Generate a NemoClaw v1alpha1 dual-sandbox config combining Hermes + OpenClaw.

    ``preset`` selects OpenClaw's outbound egress tier:
      - ``strict`` (default): inference + federation bus only (zero external egress)
      - ``gateway``: adds Telegram, Discord, and Slack (bound to OpenClaw's binary)
      - ``permissive``: adds GitHub, HuggingFace, and GET-only DuckDuckGo search
    """
    if preset not in POLICY_PRESETS:
        raise ValueError(f"Unknown preset {preset!r}; expected one of {', '.join(POLICY_PRESETS)}")
    pol = policy or SecurityPolicy()
    inf_host, inf_port = _host_port(inference_endpoint, 8080)

    hermes_net: dict[str, dict[str, Any]] = {
        "inference": {
            "name": "inference",
            "endpoints": [
                {
                    "host": inf_host,
                    "port": inf_port,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "rules": [{"allow": {"method": "POST", "path": "/v1/**"}}],
                }
            ],
            "binaries": _HERMES_BINARIES,
        },
        "federation_bus": {
            "name": "federation_bus",
            "endpoints": [
                {
                    "host": bus_host,
                    "port": bus_port,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "rules": [{"allow": {"method": "GET", "path": "/**"}}],
                }
            ],
            "binaries": _HERMES_BINARIES,
        },
    }

    openclaw_net: dict[str, dict[str, Any]] = {
        "federation_bus": {
            "name": "federation_bus",
            "endpoints": [
                {
                    "host": bus_host,
                    "port": bus_port,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "rules": [{"allow": {"method": "GET", "path": "/**"}}],
                }
            ],
            "binaries": _OPENCLAW_BINARIES,
        }
    }
    openclaw_net.update(_preset_channel_policies(preset))
    extra_hosts = [h for h in pol.allowed_egress_hosts if h not in {"127.0.0.1", "localhost", bus_host}]
    if extra_hosts:
        openclaw_net["channel_apis"] = {
            "name": "channel_apis",
            "endpoints": [
                {
                    "host": host,
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "rules": [{"allow": {"method": "POST", "path": "/**"}}],
                }
                for host in extra_hosts
            ],
            "binaries": _OPENCLAW_BINARIES,
        }

    return {
        "apiVersion": NEMOCLAW_API_VERSION,
        "kind": NEMOCLAW_KIND,
        "metadata": {
            "name": name,
            "uid": deployment_uid or str(uuid.uuid4()),
        },
        "spec": {
            "gateway": {
                "management": "external",
                "target": {"docker": {}},
                "endpoint": gateway_endpoint,
            },
            "inferenceProviders": {
                "local": {
                    "provider": "openai",
                    "endpoint": inference_endpoint,
                }
            },
            "inferences": {
                "primary": {
                    "routes": [
                        {
                            "name": "primary",
                            "providerRef": "local",
                            "overrides": {"model": model},
                        }
                    ]
                }
            },
            "sandboxes": {
                "hermes": {
                    "image": {"ref": hermes_image},
                    "network": {
                        "policy": _build_explicit_policy(
                            policy=pol,
                            rw_paths=pol.hermes_rw_paths,
                            endpoints=hermes_net,
                        )
                    },
                    "harness": {
                        "kind": "nvidia.fabric.hermes",
                        "settings": {
                            "interfaces": {
                                "api": {"port": 8642},
                                "dashboard": {"port": 9119},
                            }
                        },
                    },
                    "agent": {
                        "name": "hermes-brain",
                        "inferenceRef": "primary",
                    },
                },
                "openclaw": {
                    "image": {"ref": openclaw_image},
                    "network": {
                        "policy": _build_explicit_policy(
                            policy=pol,
                            rw_paths=pol.openclaw_rw_paths,
                            endpoints=openclaw_net,
                        )
                    },
                    "harness": {
                        "kind": "nvidia.fabric.openclaw",
                        "settings": {
                            "interfaces": {
                                "dashboard": {"port": 43000},
                            }
                        },
                    },
                    "agent": {
                        "name": "openclaw-channels",
                        "inferenceRef": "primary",
                    },
                },
            },
        },
    }


def validate_nemoclaw_config(doc: dict[str, Any]) -> list[str]:
    """Check NemoClawConfig schema structure and NermClaw security invariants.

    Returns a list of error strings (empty when valid).
    """
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["Config root must be a YAML mapping"]

    if doc.get("apiVersion") != NEMOCLAW_API_VERSION:
        errors.append(f"apiVersion must be '{NEMOCLAW_API_VERSION}'")
    if doc.get("kind") != NEMOCLAW_KIND:
        errors.append(f"kind must be '{NEMOCLAW_KIND}'")

    meta = doc.get("metadata") or {}
    if not meta.get("name"):
        errors.append("metadata.name is required")

    sandboxes = (doc.get("spec") or {}).get("sandboxes") or {}
    if not isinstance(sandboxes, dict):
        return errors + ["spec.sandboxes must be a mapping"]

    for required in ("hermes", "openclaw"):
        if required not in sandboxes:
            errors.append(f"Missing required sandbox '{required}' for combined NermClaw deployment")

    expected_kinds = {
        "hermes": "nvidia.fabric.hermes",
        "openclaw": "nvidia.fabric.openclaw",
    }
    for sname, sb in sandboxes.items():
        if not isinstance(sb, dict):
            errors.append(f"sandboxes.{sname} must be a mapping")
            continue
        if sname in expected_kinds:
            kind = (sb.get("harness") or {}).get("kind")
            if kind != expected_kinds[sname]:
                errors.append(
                    f"sandboxes.{sname}.harness.kind must be '{expected_kinds[sname]}' (got {kind!r})"
                )
        explicit = ((sb.get("network") or {}).get("policy") or {}).get("explicit")
        if not isinstance(explicit, dict):
            errors.append(f"sandboxes.{sname} must declare an explicit OpenShell network/filesystem policy")
            continue
        fs_pol = explicit.get("filesystem_policy") or {}
        if fs_pol.get("include_workdir") is not False:
            errors.append(f"sandboxes.{sname}.filesystem_policy.include_workdir must be false")
        if not explicit.get("landlock"):
            errors.append(f"sandboxes.{sname} must configure landlock compatibility")
        proc = explicit.get("process") or {}
        if str(proc.get("run_as_user", "")) in {"", "0", "root"}:
            errors.append(f"sandboxes.{sname}.process.run_as_user must be non-root")
        if str(proc.get("run_as_group", "")) in {"", "0", "root"}:
            errors.append(f"sandboxes.{sname}.process.run_as_group must be non-root")
        net_policies = explicit.get("network_policies") or {}
        if not isinstance(net_policies, dict):
            errors.append(f"sandboxes.{sname}.network_policies must be a mapping")
            continue
        for pname, pdef in net_policies.items():
            for ep in (pdef or {}).get("endpoints") or []:
                host = str((ep or {}).get("host", "")).strip()
                if not host or host == "*" or "*" in host:
                    errors.append(
                        f"sandboxes.{sname}.network_policies.{pname} must not allow wildcard egress host ({host!r})"
                    )
                if (ep or {}).get("access") == "full":
                    # WebSocket gateway hosts (e.g. gateway.discord.gg, wss-*.slack.com)
                    # use access: full without REST method rules.
                    continue
                if (ep or {}).get("enforcement") != "enforce":
                    errors.append(
                        f"sandboxes.{sname}.network_policies.{pname} endpoint '{host}' must set enforcement: enforce"
                    )

    return errors


def generate_docker_compose(
    *,
    policy: SecurityPolicy | None = None,
    bus_port: int = 18790,
    hermes_image: str = "nc-fabric-hermes:local",
    openclaw_image: str = "nc-fabric-openclaw:local",
    core_image: str = "nermclaw-core:local",
) -> dict[str, Any]:
    """Generate a hardened Docker Compose fallback mirroring OpenShell boundaries."""
    pol = policy or SecurityPolicy()
    user_spec = f"{pol.run_as_user}:{pol.run_as_group}"
    hardened = {
        "user": user_spec,
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "tmpfs": ["/tmp:rw,noexec,nosuid,size=64m"],
    }
    return {
        "services": {
            "nermclaw-bus": {
                "image": core_image,
                "command": ["nermclaw", "bus", "serve", "--host", "0.0.0.0", "--port", str(bus_port)],
                **hardened,
                "volumes": [
                    "nermclaw_memory:/state/memory",
                    "./policy.yaml:/etc/nermclaw/policy.yaml:ro",
                ],
                "networks": ["nermclaw_internal"],
                "ports": [f"127.0.0.1:{bus_port}:{bus_port}"],
            },
            "hermes": {
                "image": hermes_image,
                **hardened,
                "volumes": ["hermes_state:/state/hermes"],
                "networks": ["nermclaw_internal"],
                "environment": {
                    "NERMCLAW_BUS_URL": f"ws://nermclaw-bus:{bus_port}",
                },
                "depends_on": ["nermclaw-bus"],
            },
            "openclaw": {
                "image": openclaw_image,
                **hardened,
                "volumes": ["openclaw_state:/state/openclaw"],
                "networks": ["nermclaw_internal", "openclaw_egress"],
                "environment": {
                    "NERMCLAW_BUS_URL": f"ws://nermclaw-bus:{bus_port}",
                },
                "depends_on": ["nermclaw-bus"],
            },
        },
        "networks": {
            "nermclaw_internal": {"internal": True},
            "openclaw_egress": {},
        },
        "volumes": {
            "nermclaw_memory": {},
            "hermes_state": {},
            "openclaw_state": {},
        },
    }


def write_yaml(doc: dict[str, Any], path: Path | str) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return p


__all__ = [
    "NEMOCLAW_API_VERSION",
    "NEMOCLAW_KIND",
    "POLICY_PRESETS",
    "generate_docker_compose",
    "generate_nemoclaw_config",
    "validate_nemoclaw_config",
    "write_yaml",
]
