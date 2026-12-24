from fwmigrate.vendors.juniper_srx.parser import JuniperSRXParser
from fwmigrate.vendors.juniper_srx.model import JuniperEffectiveCandidate, JuniperSRXConfig
from fwmigrate.vendors.juniper_srx.transforms.resolution import resolve_junos_configuration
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
