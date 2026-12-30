"""Synthetic source-to-drawer contracts for configured profile usage."""

import io

from fwmigrate.web import create_app

FG = b"""config ips sensor
    edit "inspect"
        set extended-log disable
        config entries
            edit 7
                set severity high
                set action block
            next
            edit 9
                set rule 123
                set log disable
            next
        end
    next
    edit "unused"
    next
end
config firewall profile-group
    edit "bundle"
        set ips-sensor "inspect"
    next
end
config firewall policy
    edit 10
        set name "Direct"
        set status enable
        set ips-sensor "inspect"
        set profile-group "bundle"
    next
    edit 11
        set name "Indirect"
        set status disable
        set profile-group "bundle"
    next
end
"""

PAN = b"""<config version="11.1.0"><shared><profiles><vulnerability><entry name="shared-profile">
<rules><entry name="first"><severity><member>high</member></severity></entry></rules>
</entry></vulnerability></profiles></shared>
<devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
<profile-group><entry name="bundle"><vulnerability><member>shared-profile</member></vulnerability></entry></profile-group>
<rulebase><security><rules><entry name="policy"><disabled>yes</disabled>
<profile-setting><group><member>bundle</member></group></profile-setting>
</entry></rules></security></rulebase></entry>
<entry name="vsys2"><profiles><vulnerability><entry name="local-only"/></vulnerability></profiles></entry>
</vsys></entry></devices></config>"""


def preview(source, vendor="fortigate", defer=False):
    client = create_app({"TESTING": True}).test_client()
    filename = "sample.conf" if vendor == "fortigate" else "sample.xml"
    response = client.post("/api/preview", data={
        "source_vendor": vendor, "file": (io.BytesIO(source), filename), "defer_details": str(defer).lower(),
    })
    assert response.status_code == 200
    data = response.get_json()
    if defer:
        keys = ("ips_sensors", "profile_groups", "policies") if vendor == "fortigate" else (
            "security_profile_groups", "vulnerability_profiles", "policies",
        )
        for key in keys:
            assert not data["sections"][key]
            result = client.post("/api/preview/section", json={
                "source_vendor": vendor, "source_digest": data["source_digest"], "section": key,
            })
            assert result.status_code == 200
            data["sections"][key] = result.get_json()["rows"]
    return data["sections"]


def test_fortigate_profile_links_and_deferred_parity():
    sections = preview(FG)
    restored = preview(FG, defer=True)
    for key in ("ips_sensors", "profile_groups", "policies"):
        assert sections[key] == restored[key]
    sensor, unused = sections["ips_sensors"]
    assert sensor["rule_entries"] == 2
    assert sensor["signature_filters"] == 1
    assert [rule["id"] for rule in sensor["entries"]] == [7, 9]
    assert sensor["policy_references"] == 2
    first, second = sensor["referencing_policies"]
    assert set(first["assignments"]) == {"Direct", "Profile Group"}
    assert second["status"] == "Disabled"
    assert second["object_id"] == sections["policies"][1]["object_id"]
    group = sections["profile_groups"][0]
    assert group["profile_dependencies"][0]["object_id"] == sensor["object_id"]
    assert sensor["referencing_profile_groups"] == [{"name": group["name"], "scope": group["vdom"], "section": "profile_groups", "object_id": group["object_id"], "status": "Resolved"}]
    assert sections["policies"][1]["profile_dependencies"][0]["object_id"] == group["object_id"]
    assert unused["policy_references"] == 0
    assert unused["usage_status"] == "No References Found"


def test_missing_profile_does_not_assert_zero():
    sections = preview(FG.replace(b'set ips-sensor "inspect"', b'set ips-sensor "absent"'))
    assert sections["profile_groups"][0]["profile_dependencies"][0]["status"] == "Missing"
    assert sections["ips_sensors"][0]["policy_references"] == "Unverified"


def test_pan_shared_profile_via_group():
    sections = preview(PAN, "palo_alto")
    rows = {row["name"]: row for row in sections["vulnerability_profiles"]}
    assert rows["shared-profile"]["rules"] == 1
    policy, = rows["shared-profile"]["referencing_policies"]
    assert policy["assignments"] == ["Profile Group"]
    group, = rows["shared-profile"]["referencing_profile_groups"]
    assert group["section"] == "security_profile_groups"
    assert group["object_id"] == sections["security_profile_groups"][0]["object_id"]
    assert policy["status"] == "Disabled"
    assert policy["object_id"] == sections["policies"][0]["object_id"]
    assert rows["local-only"]["policy_references"] == 0


def test_fortigate_duplicate_and_vdom_scope_do_not_cross_link():
    from fwmigrate.source_reporting.security_profiles import profile_projection
    from fwmigrate.vendors.fortigate.derived import build_derived_views
    from fwmigrate.vendors.fortigate.model.security.ips import FGIPSSensor
    from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig

    config = FortiGateConfig(
        security={
            "ips_sensors": [FGIPSSensor(name="same", vdom=vdom) for vdom in ("a", "a", "b", "global")],
        },
        firewall={
            "firewall_policies": [FGFirewallPolicy(policy_id=1, ips_sensor="same", vdom=vdom) for vdom in ("a", "b")],
        },
    )
    rows = profile_projection("fortigate", config, build_derived_views(config))
    assert rows["policies"][0]["profile_dependencies"][0]["status"] == "Ambiguous"
    assert [r["policy_references"] for r in rows["ips_sensors"]] == ["Unverified", "Unverified", 1, "Unverified"]
    assert rows["ips_sensors"][2]["referencing_policies"][0]["scope"] == "b"


def test_pan_device_group_direct_and_dos_rule():
    from fwmigrate.source_reporting.security_profiles import profile_projection
    from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope
    from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
    from fwmigrate.vendors.palo_alto.model.firewall.config import PANFirewallConfig
    from fwmigrate.vendors.palo_alto.model.firewall.dos import PANDoSRule
    from fwmigrate.vendors.palo_alto.model.firewall.security_rule import PANProfileSetting, PANSecurityRule
    from fwmigrate.vendors.palo_alto.model.security.config import PANSecurityConfig
    from fwmigrate.vendors.palo_alto.model.security.profiles import PANDoSProtectionProfile, PANVulnerabilityProfile
    from fwmigrate.vendors.palo_alto.pipeline import build_derived_views

    scopes = [PANSourceScope(kind="device-group", name=name) for name in ("office", "other")]
    config = PANOSConfig(
        scopes=scopes,
        security=PANSecurityConfig(
            vulnerability_profiles=[PANVulnerabilityProfile(name="same", scope=s, source_path="profiles/vulnerability") for s in scopes],
            dos_protection_profiles=[PANDoSProtectionProfile(name="protect", scope=scopes[0], source_path="profiles/dos")],
        ),
        firewall=PANFirewallConfig(
            security_rules=[PANSecurityRule(name="one", scope=scopes[0], source_path="security",
                                            profile_setting=PANProfileSetting(profiles={"vulnerability": ["same"]}))],
            dos_rules=[PANDoSRule(name="two", protection={"aggregate": {"profile": "protect"}}, scope=scopes[0], source_path="dos")],
        ),
    )
    derived = build_derived_views(config)
    rows = profile_projection("palo_alto", config, derived)
    assert [r["policy_references"] for r in rows["vulnerability_profiles"]] == [1, 0]
    assert rows["dos_protection_profiles"][0]["rule_references"] == 1
    partial = profile_projection("palo_alto", config, derived, complete=False)
    assert partial["vulnerability_profiles"][1]["policy_references"] == "Unverified"


def test_panos_security_profile_deferred_rows_match_full_preview():
    full = preview(PAN, "palo_alto")
    deferred = preview(PAN, "palo_alto", defer=True)
    for key in ("policies", "security_profile_groups", "vulnerability_profiles"):
        assert deferred[key] == full[key]
