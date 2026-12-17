from fwmigrate.vendors.juniper_srx.parser import JuniperSRXParser
from fwmigrate.vendors.juniper_srx.model import JuniperEffectiveCandidate, JuniperSRXConfig
from fwmigrate.vendors.juniper_srx.transform.resolution import resolve_junos_configuration
from fwmigrate.vendors.juniper_srx.web_report import _detailed_provenance_rows, _project


def test_shared_resolution_preserves_source_commands_and_group_effective_state():
    parser = JuniperSRXParser(
        "\n".join((
            "set groups base system host-name inherited-router",
            "set system apply-groups base",
            "deactivate system host-name",
        ))
    )
    source = parser.tokenizer.tokenize(parser.content)
    original_state = [(command.consumed, command.handler, command.target_path) for command in source]

    resolution = resolve_junos_configuration(source)

    assert resolution.is_inactive(("system", "host-name"))
    assert not resolution.is_inactive(("system",))
    assert any(command.synthetic and command.tokens[-1] == "inherited-router" for command in resolution.commands)
    assert [(command.consumed, command.handler, command.target_path) for command in source] == original_state


def test_preview_projection_redacts_sensitive_values_in_one_nested_walk():
    projected = _project({
        "source-attributes": {"shared-secret": "clear-text", "hostname": "srx1"},
        "tokens": ["set", "system", "root-authentication", "encrypted-password", "clear-text"],
    })

    assert projected["source_attributes"]["shared_secret"] == "[REDACTED]"
    assert projected["source_attributes"]["hostname"] == "srx1"
    assert projected["tokens"][-1] == "[REDACTED]"


def test_repeated_scalar_assignments_keep_full_history_and_one_effective_candidate():
    source = "\n".join(f"set system host-name srx-{index}" for index in range(250))
    config = JuniperSRXParser(source).extract_source()

    candidates = config.field_candidate_history["hostname"]
    assert len(candidates) == 250
    assert [candidate.value for candidate in candidates[-2:]] == ["srx-248", "srx-249"]
    assert sum(candidate.effective for candidate in candidates) == 1
    assert candidates[-1].effective is True
    assert all(candidate.shadowed for candidate in candidates[:-1])


def test_policy_index_keeps_source_order_and_merges_repeated_policy_commands():
    source = "\n".join((
        "set security policies from-zone trust to-zone untrust policy first then permit",
        "set security policies from-zone trust to-zone untrust policy second then deny",
        "set security policies from-zone trust to-zone untrust policy first description first-policy",
    ))
    config = JuniperSRXParser(source).extract_source()
    policies = config.get_context().policies

    assert [policy.name for policy in policies] == ["first", "second"]
    assert policies[0].action == "permit"
    assert policies[0].description == "first-policy"


def test_deferred_detailed_provenance_redacts_secret_candidate_values():
    config = JuniperSRXConfig(field_candidate_history={
        "shared_secret": [JuniperEffectiveCandidate(field_key="shared_secret", value="clear-text-secret")],
    })

    rows = _detailed_provenance_rows(config)

    assert rows[0]["value"] == "[REDACTED]"
    assert "clear-text-secret" not in str(rows)


def test_prefix_dispatch_matches_original_handler_order(monkeypatch):
    from fwmigrate.vendors.juniper_srx.command_evaluator import JuniperCommandEvaluator

    source = """set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone trust address-book address legacy 192.0.2.2/32
set security address-book global address host 192.0.2.3/32
set applications application web protocol tcp
set security policies from-zone trust to-zone untrust policy p match application web
set security policies from-zone trust to-zone untrust policy p then permit
set security nat source rule-set n from zone trust
set security ike gateway gw address 198.51.100.1
set routing-instances vrf routing-options static route 0.0.0.0/0 next-hop 192.0.2.254
set routing-options static route 0.0.0.0/0 next-hop 192.0.2.254
set system host-name srx
set security unknown branch
set interfaces
set logical-systems a interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/24
"""
    candidate = JuniperSRXParser(source)
    config = candidate.extract_source().model_dump(mode="json")
    command_state = [command.to_sanitized_copy() for command in candidate.commands]
    monkeypatch.setattr(JuniperCommandEvaluator, "_dispatch_context",
                        JuniperCommandEvaluator._evaluate_context_fallback)
    baseline = JuniperSRXParser(source)
    assert baseline.extract_source().model_dump(mode="json") == config
    assert [command.to_sanitized_copy() for command in baseline.commands] == command_state


def test_resolution_fast_paths_keep_private_activation_state():
    parser = JuniperSRXParser("set system host-name srx\ndeactivate system host-name\n")
    parser.extract_source()
    commands = parser.commands
    before = [command.to_sanitized_copy() for command in commands]
    resolved = resolve_junos_configuration(commands, borrow_readonly=True)
    assert resolved.requires_effective_evaluation
    assert resolved.is_inactive(("system", "host-name"))
    assert resolved.commands[0] is commands[0]
    assert resolved.commands[1] is not commands[1]
    assert [command.to_sanitized_copy() for command in commands] == before


def test_simple_effective_inventory_projection_is_lazy(monkeypatch):
    from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source
    from fwmigrate.vendors.juniper_srx.transform import effective_objects
    from fwmigrate.vendors.juniper_srx.web_report import build_juniper_preview

    original = effective_objects._attributes
    calls = []
    def tracked(value):
        calls.append(type(value).__name__)
        return original(value)
    monkeypatch.setattr(effective_objects, "_attributes", tracked)
    analysis = extract_juniper_source("set security address-book global address host 192.0.2.1/32\n")
    assert "JuniperAddress" not in calls
    preview = build_juniper_preview(analysis, defer_details=True)
    assert "JuniperAddress" not in calls
    rows = build_juniper_preview(analysis, detail_section="effective_objects")["rows"]
    assert len(rows) == preview["deferred_sections"]["effective_objects"]
    assert any(row["name"] == "host" for row in rows)
    assert "JuniperAddress" in calls
