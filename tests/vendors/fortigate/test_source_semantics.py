from fwmigrate.vendors.fortigate.command_evaluator import CommandEvaluation
from fwmigrate.vendors.fortigate.extraction import common
from fwmigrate.vendors.fortigate.extraction.source_metadata import capture_source_metadata
from fwmigrate.vendors.fortigate.model.zone import FGZone
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def test_interface_ip_is_the_explicit_source_value():
    source = '''config system interface
    edit "wan1"
        set ip 192.0.2.10 255.255.255.0
    next
end
'''
    analysis = FortiGateSourceReporter().analyze_source(source)
    interface = next(item for item in analysis.extracted.config.interfaces if item.name == "wan1")
    assert interface.ip == "192.0.2.10 255.255.255.0"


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
        assert analysis.extracted.config.vips[0].type is None
        assert analysis.extracted.config.policies[0].action is None
        assert analysis.extracted.config.policies[1].action == 'accept'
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
    phase1 = analysis.extracted.config.ipsec_phase1[0]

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
    interface = analysis.extracted.config.interfaces[0]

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
    policy = analysis.extracted.config.policies[0]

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
    policy = analysis.extracted.config.policies[0]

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

    assert analysis.extracted.config.address_groups[0].members is None
    assert analysis.extracted.config.service_groups[0].members is None
    assert analysis.derived.services.groups[0].members is None


def test_unknown_secret_command_is_redacted_at_extraction_boundary():
    analysis = FortiGateSourceReporter().analyze_source('''config system interface
    edit "wan1"
        set vendor-secret "do-not-retain-this"
    next
end
''')
    interface = analysis.extracted.config.interfaces[0]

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

    assert analysis.extracted.config.interfaces[0].raw_extra == {}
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


def test_user_group_membership_preserves_missing_empty_and_command_state():
    for commands, expected in (
        ('', None), ('set member', []), ('set member alice', ['alice']),
        ('set member alice\nappend member bob', ['alice', 'bob']),
        ('set member alice\nunset member', None),
    ):
        analysis = FortiGateSourceReporter().analyze_source(
            f'config user group\nedit users\n{commands}\nnext\nend\n')
        group = analysis.extracted.config.user_groups[0]
        assert group.members == expected
        assert ('members' in group.explicit_fields) == (expected is not None)
