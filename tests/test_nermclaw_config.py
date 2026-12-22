from __future__ import annotations

from nermclaw.config_gen import (
    NEMOCLAW_API_VERSION,
    NEMOCLAW_KIND,
    generate_docker_compose,
    generate_nemoclaw_config,
    validate_nemoclaw_config,
)
from nermclaw.policy import SecurityPolicy


def test_generated_nemoclaw_config_passes_all_invariants() -> None:
    pol = SecurityPolicy(allowed_egress_hosts=("127.0.0.1", "api.telegram.org"))
    doc = generate_nemoclaw_config(
        name="nermclaw-test",
        inference_endpoint="http://172.20.0.1:8080/v1",
        model="qwen3:4b",
        policy=pol,
    )
    assert doc["apiVersion"] == NEMOCLAW_API_VERSION
    assert doc["kind"] == NEMOCLAW_KIND
    assert validate_nemoclaw_config(doc) == []

    sandboxes = doc["spec"]["sandboxes"]
    assert sandboxes["hermes"]["harness"]["kind"] == "nvidia.fabric.hermes"
    assert sandboxes["openclaw"]["harness"]["kind"] == "nvidia.fabric.openclaw"
    assert "channel_apis" not in sandboxes["hermes"]["network"]["policy"]["explicit"]["network_policies"]
    assert "channel_apis" in sandboxes["openclaw"]["network"]["policy"]["explicit"]["network_policies"]


def test_validator_rejects_root_wildcard_and_missing_sandbox() -> None:
    doc = generate_nemoclaw_config()
    doc["spec"]["sandboxes"]["hermes"]["network"]["policy"]["explicit"]["process"]["run_as_user"] = "0"
    doc["spec"]["sandboxes"]["openclaw"]["network"]["policy"]["explicit"]["network_policies"]["wild"] = {
        "name": "wild",
        "endpoints": [{"host": "*", "port": 443, "enforcement": "audit"}],
    }
    del doc["spec"]["sandboxes"]["openclaw"]["network"]["policy"]["explicit"]["filesystem_policy"]["include_workdir"]
    errors = validate_nemoclaw_config(doc)
    assert any("non-root" in e for e in errors)
    assert any("wildcard" in e for e in errors)
    assert any("enforcement: enforce" in e for e in errors)
    assert any("include_workdir" in e for e in errors)

    doc2 = generate_nemoclaw_config()
    del doc2["spec"]["sandboxes"]["openclaw"]
    assert any("Missing required sandbox 'openclaw'" in e for e in validate_nemoclaw_config(doc2))


def test_docker_compose_fallback_is_hardened() -> None:
    dc = generate_docker_compose()
    assert dc["networks"]["nermclaw_internal"]["internal"] is True
    for svc_name in ("nermclaw-bus", "hermes", "openclaw"):
        svc = dc["services"][svc_name]
        assert svc["read_only"] is True
        assert svc["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert svc["user"] == "10001:10001"
    # Hermes sits only on the internal federation network (no direct internet egress).
    assert dc["services"]["hermes"]["networks"] == ["nermclaw_internal"]
    assert "openclaw_egress" in dc["services"]["openclaw"]["networks"]


def test_policy_presets_scope_endpoints_and_binaries() -> None:
    strict = generate_nemoclaw_config(preset="strict")
    assert validate_nemoclaw_config(strict) == []
    strict_oc = strict["spec"]["sandboxes"]["openclaw"]["network"]["policy"]["explicit"]["network_policies"]
    assert set(strict_oc) == {"federation_bus"}

    gw = generate_nemoclaw_config(preset="gateway")
    assert validate_nemoclaw_config(gw) == []
    gw_oc = gw["spec"]["sandboxes"]["openclaw"]["network"]["policy"]["explicit"]["network_policies"]
    gw_h = gw["spec"]["sandboxes"]["hermes"]["network"]["policy"]["explicit"]["network_policies"]
    assert {"federation_bus", "telegram", "discord", "slack"}.issubset(gw_oc)
    assert "telegram" not in gw_h
    assert gw_oc["telegram"]["binaries"] == [{"path": "/usr/local/bin/node"}]
    assert gw_h["inference"]["binaries"] == [{"path": "/usr/local/bin/hermes"}]

    perm = generate_nemoclaw_config(preset="permissive")
    assert validate_nemoclaw_config(perm) == []
    perm_oc = perm["spec"]["sandboxes"]["openclaw"]["network"]["policy"]["explicit"]["network_policies"]
    assert {"github", "huggingface", "web_search"}.issubset(perm_oc)
    # DuckDuckGo search must remain GET-only (no POST exfiltration sink).
    for ep in perm_oc["web_search"]["endpoints"]:
        assert ep["rules"] == [{"allow": {"method": "GET", "path": "/**"}}]
