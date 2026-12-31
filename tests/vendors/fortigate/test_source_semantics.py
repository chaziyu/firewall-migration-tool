import os

import pytest

from fwmigrate.vendors.fortigate.command_evaluator import CommandEvaluation
from fwmigrate.vendors.fortigate import command_evaluator
from fwmigrate.vendors.fortigate.extraction import common
from fwmigrate.vendors.fortigate.extraction import evaluation
from fwmigrate.vendors.fortigate.extraction.source_metadata import capture_source_metadata
from fwmigrate.vendors.fortigate.model.network.zone import FGZone
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate import parser as fortigate_parser
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.nodes import CommandNode, UnknownCommandNode


def test_interface_ip_is_the_explicit_source_value():
    source = '''config system interface
    edit "wan1"
        set ip 192.0.2.10 255.255.255.0
    next
end
'''
    analysis = FortiGateSourceReporter().analyze_source(source)
    interface = next(item for item in analysis.extracted.config.network.interfaces if item.name == "wan1")
    assert interface.ip == "192.0.2.10 255.255.255.0"


@pytest.mark.native
def test_native_parser_entry_point_delegates_and_returns_tree(monkeypatch):
    import pytest

    if os.environ.get("FWMIGRATE_NATIVE_MODE") == "off":
        pytest.skip("Native parser delegation is covered by the required-native job")
    native = pytest.importorskip("fwmigrate.vendors.fortigate._fortigate_native")
    original = native.parse_fortigate_compact
    calls = []

    def delegated(*args):
        calls.append(args[0])
        return original(*args)

    monkeypatch.setattr(native, "parse_fortigate_compact", delegated)
    tree = fortigate_parser.parse_fortigate_config(
        "config system interface\n edit wan1\n set ip 192.0.2.1 255.255.255.0\n next\nend\n"
    )

    assert calls
    assert tree.configs[0].name == "system interface"
    assert tree.configs[0].edits[0].commands[0].key == "ip"


def test_capture_source_metadata_from_config_version_header():
    tree = parse_fortigate_config(
        "# unrelated\n"
        "#config-version=FG100E-7.2.13-FW-build1762-260128:opmode=0:vdom=0\n"
    )

    assert capture_source_metadata(tree).fortios_version == "7.2.13"


def test_capture_source_metadata_rejects_missing_or_malformed_header():
    for source in (
        "# unrelated\n",
        "#config-version=FG100E-7.2.13-build1762\n",
        "#config-version=7.2.13\n",
    ):
        assert capture_source_metadata(
            parse_fortigate_config(source)
        ).fortios_version is None


def test_documented_effective_values_are_versioned_and_do_not_fill_source_fields():
    from fwmigrate.vendors.fortigate.transform.effective_values import effective_value
    config = '''config firewall policy
edit 1
next
edit 2
set action accept
next
end
config firewall vip
edit web
set extip 192.0.2.1
set mappedip 198.51.100.1
next
end
'''
    reporter = FortiGateSourceReporter()
    for version, expected in [('7.2.13', 'static-nat'), ('7.4.6', 'static-nat'), ('6.0.0', None), (None, None)]:
        header = f'#config-version=FG100E-{version}-FW-build1762-260128\n' if version else ''
        analysis = reporter.analyze_source(header + config)
        assert analysis.extracted.config.nat.vips[0].type is None
        assert analysis.extracted.config.firewall.firewall_policies[0].action is None
        assert analysis.extracted.config.firewall.firewall_policies[1].action == 'accept'
        assert effective_value(analysis.derived, 'root', 'vip', 'web', 'type') == expected
        assert effective_value(analysis.derived, 'root', 'policy', 1, 'action') == ('deny' if version in {'7.2.13', '7.4.6'} else None)
        assert effective_value(analysis.derived, 'root', 'policy', 2, 'action') is None
        assert effective_value(analysis.derived, 'other', 'vip', 'web', 'type') is None
        assert all(row.origin == 'FORTIOS_DEFAULT' and row.reference for row in analysis.derived.effective_values)


def test_missing_vpn_source_fields_remain_unconfigured():
    analysis = FortiGateSourceReporter().analyze_source('''config vpn ipsec phase1-interface
    edit "MINIMAL"
        set interface "wan1"
    next
end
''')
    phase1 = analysis.extracted.config.vpn.ipsec_phase1[0]

    assert phase1.ike_version is None
    assert phase1.remote_gw is None
    assert "ike_version" not in phase1.explicit_fields
    assert "remote_gw" not in phase1.explicit_fields


def test_explicit_fields_and_unknown_safe_settings_follow_source():
    analysis = FortiGateSourceReporter().analyze_source('''config system interface
    edit "wan1"
        set ip 192.0.2.10 255.255.255.0
        set vendor-option preserve-me
    next
end
''')
    interface = analysis.extracted.config.network.interfaces[0]

    assert interface.explicit_fields == {"ip"}
    assert interface.raw_extra == {"vendor-option": "preserve-me"}


def test_policy_absent_selectors_remain_unconfigured():
    analysis = FortiGateSourceReporter().analyze_source('''config firewall policy
    edit 1
        set srcaddr "all"
        append srcaddr "trusted"
    next
end
''')
    policy = analysis.extracted.config.firewall.firewall_policies[0]

    assert policy.srcintf is None
    assert policy.dstintf is None
    assert policy.srcaddr == ["all", "trusted"]
    assert policy.dstaddr is None
    assert policy.service is None
    assert policy.explicit_fields == {"srcaddr"}


def test_policy_unset_removes_the_source_value():
    analysis = FortiGateSourceReporter().analyze_source('''config firewall policy
    edit 1
        set srcaddr "all"
        unset srcaddr
    next
end
''')
    policy = analysis.extracted.config.firewall.firewall_policies[0]

    assert policy.srcaddr is None
    assert "srcaddr" not in policy.explicit_fields


def test_group_membership_absence_survives_extraction_and_derived_views():
    analysis = FortiGateSourceReporter().analyze_source('''config firewall addrgrp
    edit "empty-source-group"
    next
end
config firewall service group
    edit "empty-source-services"
    next
end
''')

    assert analysis.extracted.config.objects.address_groups[0].members is None
    assert analysis.extracted.config.objects.service_groups[0].members is None
    assert analysis.derived.services.groups[0].members is None


def test_unknown_secret_command_is_redacted_at_extraction_boundary():
    analysis = FortiGateSourceReporter().analyze_source('''config system interface
    edit "wan1"
        set vendor-secret "do-not-retain-this"
    next
end
''')
    interface = analysis.extracted.config.network.interfaces[0]

    assert interface.raw_extra == {"vendor-secret": "[REDACTED]"}
    assert "do-not-retain-this" not in repr(analysis.extracted.config)


def test_unknown_secret_set_then_unset_leaves_no_source_value():
    analysis = FortiGateSourceReporter().analyze_source('''config system interface
    edit "wan1"
        set vendor-secret "do-not-retain-this"
        unset vendor-secret
    next
end
''')

    assert analysis.extracted.config.network.interfaces[0].raw_extra == {}
    assert "do-not-retain-this" not in repr(analysis)
def test_source_model_kwargs_resolves_each_source_key_once(monkeypatch):
    original = common._model_field_name
    resolved = []

    def track(source_key, field_map):
        resolved.append(source_key)
        return original(source_key, field_map)

    monkeypatch.setattr(common, "_model_field_name", track)
    attributes = common.source_model_kwargs(
        CommandEvaluation(values={"interface": ["port1"]}, explicit_fields={"interface"}),
        model_type=FGZone,
        name="inside",
        field_map={"interface": "members"},
    )

    zone = FGZone(**attributes)
    assert resolved.count("interface") == 1
    assert zone.members == ["port1"]
    assert zone.explicit_fields == {"members"}


def test_multi_edit_sequence_uses_list_input_and_extraction_cache(monkeypatch):
    from fwmigrate.vendors.fortigate.nodes import CommandNode, EditNode

    calls = []
    original = evaluation.evaluate_commands

    def capture(commands, **kwargs):
        calls.append(commands)
        return original(commands, **kwargs)

    monkeypatch.setattr(evaluation, "evaluate_commands", capture)
    edits = (
        EditNode("ldap", commands=[CommandNode("set", "server", ["first"])]),
        EditNode("ldap", commands=[CommandNode("set", "port", ["389"])]),
    )
    cache = evaluation.CommandEvaluationCache()

    with evaluation.use_evaluation_cache(cache):
        first = evaluation.evaluate_edit_sequence("user ldap", edits)
        second = evaluation.evaluate_edit_sequence("user ldap", edits)

    assert first is second
    assert len(calls) == 1
    assert type(calls[0]) is list
    assert first.values == {"server": "first", "port": 389}


def test_user_group_membership_preserves_missing_empty_and_command_state():
    for commands, expected in (
        ('', None), ('set member', []), ('set member alice', ['alice']),
        ('set member alice\nappend member bob', ['alice', 'bob']),
        ('set member alice\nunset member', None),
    ):
        analysis = FortiGateSourceReporter().analyze_source(
            f'config user group\nedit users\n{commands}\nnext\nend\n')
        group = analysis.extracted.config.identity.user_groups[0]
        assert group.members == expected
        assert ('members' in group.explicit_fields) == (expected is not None)


@pytest.mark.native
@pytest.mark.parity
def test_native_command_evaluation_matches_python_and_uses_fast_path(monkeypatch):
    import pytest

    native = pytest.importorskip("fwmigrate.vendors.fortigate._fortigate_native")
    commands = [
        CommandNode("set", "members", ["alice"]),
        CommandNode("append", "members", ["bob"]),
        CommandNode("unset", "members"),
        CommandNode("set", "members", []),
        CommandNode("set", "enabled", []),
        CommandNode("set", "comment", ["one", "two"]),
        CommandNode("set", "priority", ["+١_٢"]),
        CommandNode("set", "ports", ["9_999999999999999999999"]),
        CommandNode("append", "ports", ["٣"]),
        CommandNode("set", "overlap", ["4", "5"]),
        CommandNode("set", "vendor-option", ["a", "b"]),
        CommandNode("append", "vendor-option", ["c"]),
    ]
    fields = {
        "list_fields": {"members", "overlap"},
        "integer_fields": {"priority", "overlap"},
        "integer_list_fields": {"ports", "overlap"},
        "scalar_fields": {"comment", "enabled", "overlap"},
        "declared_fields": {"members", "enabled", "comment", "priority", "ports", "overlap"},
    }
    original = [CommandNode(c.operation, c.key, list(c.values)) for c in commands]
    monkeypatch.setattr(command_evaluator, "_native_evaluate_commands", lambda: None)
    expected = command_evaluator.evaluate_commands(commands, **fields)
    calls = []

    def native_call(*args):
        calls.append(args)
        return native.evaluate_commands(*args)

    monkeypatch.setattr(command_evaluator, "_native_evaluate_commands", lambda: native_call)
    actual = command_evaluator.evaluate_commands(commands, **fields)

    assert calls
    assert actual == expected
    assert native.evaluate_commands(tuple(calls[0][0]), *calls[0][1:]) is not NotImplemented
    assert actual.values == {
        "members": [], "enabled": True, "comment": "one two", "priority": 12,
        "ports": [9999999999999999999999, 3], "overlap": [4, 5],
    }
    assert actual.untyped_values == {"vendor-option": ["a", "b", "c"]}
    assert commands == original


@pytest.mark.native
def test_native_command_evaluation_declines_whole_unsupported_sequence_without_mutation():
    import pytest

    native = pytest.importorskip("fwmigrate.vendors.fortigate._fortigate_native")
    commands = [
        CommandNode("set", "members", ["before"]),
        CommandNode("append", "comment", ["unsupported for scalar"]),
        UnknownCommandNode("mystery", ["kept"]),
    ]
    snapshot = [
        (node.operation, node.key, list(node.values)) if isinstance(node, CommandNode)
        else (node.keyword, list(node.values))
        for node in commands
    ]

    assert native.evaluate_commands(
        commands,
        CommandNode,
        {"members"},
        set(),
        set(),
        {"comment"},
        {"members", "comment"},
    ) is NotImplemented
    assert [
        (node.operation, node.key, list(node.values)) if isinstance(node, CommandNode)
        else (node.keyword, list(node.values))
        for node in commands
    ] == snapshot
    for suffix in (
        [CommandNode("append", "priority", ["2"])],
        [UnknownCommandNode("mystery", ["kept"])],
    ):
        assert native.evaluate_commands(
            [CommandNode("set", "members", ["before"]), *suffix],
            CommandNode,
            {"members"},
            {"priority"},
            set(),
            {"comment"},
            {"members", "priority", "comment"},
        ) is NotImplemented


@pytest.mark.native
@pytest.mark.parity
def test_native_command_evaluation_declines_malformed_integer_and_python_fallback_preserves_it(monkeypatch):
    import pytest

    native = pytest.importorskip("fwmigrate.vendors.fortigate._fortigate_native")
    commands = (CommandNode("set", "priority", ["not-an-int"]),)
    assert native.evaluate_commands(
        commands, CommandNode, set(), {"priority"}, set(), set(), {"priority"}
    ) is NotImplemented

    monkeypatch.setattr(command_evaluator, "_native_evaluate_commands", lambda: native.evaluate_commands)
    result = command_evaluator.evaluate_commands(commands, integer_fields={"priority"})
    assert result.values == {}
    assert result.untyped_values == {"unparsed_priority": "not-an-int"}


@pytest.mark.fallback
def test_command_evaluation_falls_back_when_native_method_is_absent(monkeypatch):
    commands = [CommandNode("set", "members", ["alice"])]
    monkeypatch.setattr(command_evaluator, "_native_evaluate_commands", lambda: None)

    result = command_evaluator.evaluate_commands(commands, list_fields={"members"})

    assert result.values == {"members": ["alice"]}


@pytest.mark.fallback
def test_command_evaluation_keeps_generators_on_python_path(monkeypatch):
    def fail_if_called(*_args):
        raise AssertionError("native path used for generator")

    monkeypatch.setattr(command_evaluator, "_native_evaluate_commands", lambda: fail_if_called)
    commands = (node for node in [CommandNode("set", "members", ["alice"])])

    result = command_evaluator.evaluate_commands(commands, list_fields={"members"})

    assert result.values == {"members": ["alice"]}
