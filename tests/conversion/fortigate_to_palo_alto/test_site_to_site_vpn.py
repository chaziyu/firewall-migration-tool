"""Offline site-to-site candidates and fail-closed boundaries."""

from fwmigrate.conversion.fortigate_to_palo_alto import FortiGateToPaloAltoPlanner, PANMigrationOptions
from fwmigrate.conversion.fortigate_to_palo_alto.planning.vpn import vpn_mapping_requirements
from fwmigrate.conversion.fortigate_to_palo_alto.plan_dependencies import build_plan_dependency_index, item_key
from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
from fwmigrate.conversion.fortigate_to_palo_alto.rendering import cli_paths
from fwmigrate.conversion.fortigate_to_palo_alto.target.profile import vpn_lifetime_unit
from fwmigrate.conversion.fortigate_to_palo_alto.validation import validate_plan
from dataclasses import replace
import json

import pytest
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.vpn.ipsec import FGIPsecPhase1, FGIPsecPhase2
from fwmigrate.vendors.fortigate.transform.effective_values import resolve_vpn_field
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def fixture():
    parent = FGIPsecPhase1(
        name="branch", vdom="root", type="static", ip_version="4", interface="wan",
        local_gw="0.0.0.0", remote_gw="198.51.100.1", ike_version="2",
        authmethod="psk", proposal=["aes256-sha256"], dhgrp=[14], keylife=28800,
        mode_cfg="disable", eap="disable", xauthtype="disable", ppk="disable",
        network_overlay="disable", passive_mode="disable", add_route="disable", dpd="disable",
        transport="udp", rekey="enable", nattraversal="enable", fragmentation="enable",
        peertype="any", psk_configured=True,
    )
    child = FGIPsecPhase2(
        name="child", phase1name="branch", encapsulation="tunnel-mode",
        auto_negotiate="disable", keepalive="disable", add_route="phase1",
        keylife_type="seconds", pfs="disable", keylifeseconds=3600,
        proposal=["aes256-sha256"], replay="enable", protocol=0, src_port=0, dst_port=0,
        src_addr_type="subnet", dst_addr_type="subnet",
        src_subnet="192.0.2.0 255.255.255.0", dst_subnet="203.0.113.0 255.255.255.0",
    )
    source = FortiGateConfig(network={"interfaces": [FGInterface(name="wan", vdom="root", type="physical",
                                              ip="198.51.100.2 255.255.255.0"),
                                  FGInterface(name="branch", vdom="root", type="tunnel",
                                              interface="wan", ip="0.0.0.0 0.0.0.0")]},
        vpn={"ipsec_phase1": [parent], "ipsec_phase2": [child]})
    options = PANMigrationOptions(vdoms={"root": {"vsys": "vsys1", "virtual_router": "default"}},
                                  interfaces={"root": {
                                      "wan": {"target_interface": "ethernet1/1"},
                                      "branch": {"target_interface": "tunnel.1"},
                                  }})
    return source, options


def test_nonsecret_candidate_groups_children_and_holds_forwarding():
    source, options = fixture()
    source.vpn.ipsec_phase2.append(source.vpn.ipsec_phase2[0].model_copy(update={
        "name": "child2", "dst_subnet": "192.0.2.0 255.255.255.0"}))
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ike_gateways) == len(plan.ike_crypto_profiles) == len(plan.ipsec_crypto_profiles) == 1
    assert len(plan.ipsec_tunnels) == 1
    assert len(plan.ipsec_tunnels[0].proxy_ids) == 2
    assert plan.ipsec_crypto_profiles[0].dh_group == "no-pfs"
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["export_held"] is True
    assert any("set network ike crypto-profiles ike-crypto-profiles" in c for c in rendered.commands)
    assert any("set network ike crypto-profiles ipsec-crypto-profiles" in c for c in rendered.commands)
    assert next(i for i in plan.interfaces if i.source_name == "branch").interface_family == "tunnel"
    assert any(i.code == "VPN_AUTHENTICATION_REQUIRED" for i in plan.issues)
    assert not any("tunnel.1" in c or "ike gateway" in c for c in rendered.commands)


def test_conflicting_crypto_and_orphan_are_accounted_for():
    source, options = fixture()
    source.vpn.ipsec_phase2.extend([
        source.vpn.ipsec_phase2[0].model_copy(update={"name": "other", "proposal": ["aes128-sha256"]}),
        source.vpn.ipsec_phase2[0].model_copy(update={"name": "orphan", "phase1name": "missing"}),
    ])
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert not plan.ipsec_tunnels
    assert {i.code for i in plan.issues} >= {"VPN_PHASE2_CRYPTO_CONFLICT", "VPN_ORPHAN_PHASE2"}


def test_invalid_explicit_and_unknown_defaults_do_not_fall_back():
    source, options = fixture()
    child = source.vpn.ipsec_phase2[0]
    child.keylifeseconds = None
    child.explicit_fields.add("keylifeseconds")
    assert resolve_vpn_field(child, "ipsec_phase2", "keylifeseconds", "7.4.6", complete_source=True) is None
    assert resolve_vpn_field(child, "ipsec_phase2", "dhgrp", "unknown", complete_source=True) is None
    assert resolve_vpn_field(child, "ipsec_phase2", "pfs", "7.4.6").origin == "EXPLICIT"
    child.pfs = None
    assert resolve_vpn_field(child, "ipsec_phase2", "pfs", "7.4.6") is None
    assert resolve_vpn_field(child, "ipsec_phase2", "pfs", "7.4.6", complete_source=True).origin == "FORTIOS_DEFAULT"
    assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


def test_unsupported_crypto_and_dynamic_peer_do_not_generate_candidates():
    source, options = fixture()
    source.vpn.ipsec_phase1[0].proposal.append("aes128-sha384")
    result = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert not result.ipsec_tunnels
    assert any(i.code == "VPN_CRYPTO_PROPOSAL_NOT_EQUIVALENT" for i in result.issues)
    source.vpn.ipsec_phase1[0].type = "dynamic"
    result = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert any(i.code == "VPN_TYPE_OUT_OF_SCOPE" for i in result.issues)


def test_shared_preflight_and_mapping_collision():
    source, options = fixture()
    assert vpn_mapping_requirements(source, None) == (("root", "branch", "wan"),)
    source.vpn.ipsec_phase1.append(source.vpn.ipsec_phase1[0].model_copy(update={"name": "other"}))
    source.network.interfaces.append(source.network.interfaces[1].model_copy(update={"name": "other"}))
    source.vpn.ipsec_phase2.append(source.vpn.ipsec_phase2[0].model_copy(update={
        "name": "other-p2", "phase1name": "other", "dst_subnet": "192.0.2.0 255.255.255.0"}))
    options = PANMigrationOptions(vdoms=options.vdoms, interfaces={"root": {
        "wan": {"target_interface": "ethernet1/1"},
        "branch": {"target_interface": "tunnel.1"}, "other": {"target_interface": "tunnel.1"}}})
    result = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert not result.ipsec_tunnels
    assert any(i.code == "VPN_SOURCE_AMBIGUOUS" for i in result.issues)


def test_parser_redacts_secret_and_preserves_typed_behavior():
    analysis = FortiGateSourceReporter().analyze_source('''config vpn ipsec phase1-interface
 edit branch
  set psksecret "SECRET_CANARY"
  set ppk-secret "PPK_CANARY"
  set ip-version 4
  set passive-mode disable
  set network-overlay disable
 next
end
config vpn ipsec phase2-interface
 edit child
  set keylife-type seconds
  set encapsulation tunnel-mode
  set add-route disable
 next
end
''')
    source = analysis.extracted.config
    assert source.vpn.ipsec_phase1[0].ip_version == "4"
    assert source.vpn.ipsec_phase2[0].keylife_type == "seconds"
    assert "SECRET_CANARY" not in source.model_dump_json()
    assert "PPK_CANARY" not in source.model_dump_json()


def test_exact_lifetime_and_independent_profile_validation():
    assert vpn_lifetime_unit(28800) == ("seconds", 28800)
    assert vpn_lifetime_unit(86400) == ("minutes", 1440)
    assert vpn_lifetime_unit(65537) is None
    assert vpn_lifetime_unit(0) is None
    source, options = fixture()
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    invalid = replace(plan.ike_crypto_profiles[0], encryption=("unknown",))
    plan = replace(plan, ike_crypto_profiles=(invalid,))
    validation = validate_plan(plan)
    assert any(i.code == "invalid_vpn_crypto_profile" for i in validation.issues)
    rendered = PANSetRenderer().render(plan)
    assert not any("ike-crypto-profiles" in c for c in rendered.commands)
    assert not rendered.report["vpn_candidates"]


def test_overlapping_selectors_and_missing_tunnel_are_held():
    source, options = fixture()
    source.vpn.ipsec_phase2.append(source.vpn.ipsec_phase2[0].model_copy(update={
        "name": "overlap", "dst_subnet": "203.0.113.0 255.255.255.128"}))
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ipsec_tunnels) == 1
    assert len(plan.ipsec_tunnels[0].proxy_ids) == 2
    assert any("Within-tunnel selector overlap" in action for action in plan.ike_gateways[0].completion_actions)
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["export_held"]
    assert not any("tunnel.1" in c or "ike gateway" in c for c in rendered.commands)
    source.vpn.ipsec_phase2.pop()
    source.network.interfaces.pop()
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ipsec_tunnels) == 1
    assert vpn_mapping_requirements(source, None) == (("root", "branch", "wan"),)
    placeholder = next(i for i in plan.interfaces if i.source_name == "branch")
    assert placeholder.status.value == "MANUAL_REVIEW"
    assert not placeholder.ipv4_addresses
    assert len(source.network.interfaces) == 1
    assert any("interface record missing" in a for a in plan.ike_gateways[0].completion_actions)
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["export_held"]
    assert not any("tunnel.1" in c or "ike gateway" in c for c in rendered.commands)
    source.network.interfaces.clear()
    assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


@pytest.mark.parametrize("mode", ["main", "aggressive"])
def test_ikev1_mode_and_fqdn_are_preserved(mode):
    source, options = fixture()
    parent = source.vpn.ipsec_phase1[0]
    parent.ike_version = "1"
    parent.mode = mode
    parent.remote_gw = "0.0.0.0"
    parent.remotegw_ddns = "vpn.example.com"
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    gateway = plan.ike_gateways[0]
    assert (gateway.ike_version, gateway.exchange_mode) == ("1", mode)
    assert (gateway.peer_type, gateway.peer_address) == ("fqdn", "vpn.example.com")


def test_multiple_dh_and_volume_lifetime_are_blocked():
    source, options = fixture()
    child = source.vpn.ipsec_phase2[0]
    child.pfs = "enable"
    child.dhgrp = [14, 19]
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert not plan.ipsec_tunnels
    assert any(i.code == "VPN_CRYPTO_PROPOSAL_NOT_EQUIVALENT" for i in plan.issues)
    child.dhgrp = [14]
    child.keylife_type = "both"
    child.keylifekbs = 1000
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert not plan.ipsec_tunnels
    assert any(i.code == "VPN_UNSUPPORTED_SEMANTIC" for i in plan.issues)


def test_duplicate_gateway_tuple_blocks_both_candidates():
    source, options = fixture()
    source.vpn.ipsec_phase1.append(source.vpn.ipsec_phase1[0].model_copy(update={"name": "other"}))
    source.network.interfaces.append(source.network.interfaces[1].model_copy(update={"name": "other"}))
    source.vpn.ipsec_phase2.append(source.vpn.ipsec_phase2[0].model_copy(update={
        "name": "other-child", "phase1name": "other", "dst_subnet": "192.0.2.0 255.255.255.0"}))
    options = PANMigrationOptions(vdoms=options.vdoms, interfaces={"root": {
        "wan": {"target_interface": "ethernet1/1"},
        "branch": {"target_interface": "tunnel.1"},
        "other": {"target_interface": "tunnel.2"},
    }})
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert not plan.ipsec_tunnels
    assert sum(i.code == "VPN_SOURCE_AMBIGUOUS" for i in plan.issues) == 4


def test_invalid_held_candidate_is_not_reported_as_complete():
    source, options = fixture()
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    tunnel = replace(plan.ipsec_tunnels[0], crypto_profile="missing")
    plan = replace(plan, ipsec_tunnels=(tunnel,))
    assert any(i.code == "invalid_vpn_candidate" for i in validate_plan(plan).issues)
    assert not PANSetRenderer().render(plan).report["vpn_candidates"]


def test_candidate_dependencies_use_device_profiles_without_a_cycle():
    source, options = fixture()
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    index = build_plan_dependency_index(plan, None)
    gateway, tunnel = plan.ike_gateways[0], plan.ipsec_tunnels[0]
    assert item_key(gateway) in index.dependents_by_item[item_key(plan.ike_crypto_profiles[0])]
    assert item_key(tunnel) in index.dependents_by_item[item_key(gateway)]
    assert item_key(tunnel) in index.dependents_by_item[item_key(plan.ipsec_crypto_profiles[0])]
    interface = next(i for i in plan.interfaces if i.source_name == "branch")
    assert item_key(tunnel) in index.dependents_by_item[item_key(interface)]
    assert item_key(interface) not in index.dependents_by_item[item_key(tunnel)]


def test_verified_candidate_paths_are_disabled_and_never_contain_credentials():
    source, options = fixture()
    source.vpn.ipsec_phase1[0].dhgrp = [19, 14]
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert plan.ike_crypto_profiles[0].dh_groups == ("group19", "group14")
    gateway = plan.ike_gateways[0]
    tunnel = plan.ipsec_tunnels[0]
    gateway_paths = cli_paths.ike_gateway_candidate(gateway)
    tunnel_paths = cli_paths.ipsec_tunnel_candidate(tunnel)
    assert ("device", "network", "ike", "gateway", gateway.target_name, "disabled", "yes") in gateway_paths
    assert not any("authentication" in path for path in gateway_paths)
    assert any(path[-2:] == ("protocol", "any") for path in tunnel_paths)
    assert not any("gateway" in command or "tunnel ipsec" in command
                   for command in PANSetRenderer().render(plan).commands)


def test_scoped_names_and_output_are_stable_across_source_order():
    source, options = fixture()
    source.network.interfaces.extend(i.model_copy(update={"vdom": "tenant"}) for i in tuple(source.network.interfaces))
    source.vpn.ipsec_phase1.append(source.vpn.ipsec_phase1[0].model_copy(update={"vdom": "tenant"}))
    source.vpn.ipsec_phase2.append(source.vpn.ipsec_phase2[0].model_copy(update={"vdom": "tenant"}))
    options = PANMigrationOptions(vdoms={
        "root": {"vsys": "vsys1", "virtual_router": "default"},
        "tenant": {"vsys": "vsys2", "virtual_router": "tenant-router"},
    }, interfaces={
        "root": {"wan": {"target_interface": "ethernet1/1"}, "branch": {"target_interface": "tunnel.1"}},
        "tenant": {"wan": {"target_interface": "ethernet1/2"}, "branch": {"target_interface": "tunnel.2"}},
    })
    planner = FortiGateToPaloAltoPlanner()
    first = planner.plan(source, None, options)
    assert len({gateway.target_name for gateway in first.ike_gateways}) == 2
    assert len(first.ike_crypto_profiles) == 1
    source.network.interfaces.reverse()
    source.vpn.ipsec_phase1.reverse()
    source.vpn.ipsec_phase2.reverse()
    second = planner.plan(source, None, options)
    first_cli = PANSetRenderer().render(first).commands
    second_cli = PANSetRenderer().render(second).commands
    assert tuple(c for c in first_cli if "crypto-profiles" in c) == tuple(
        c for c in second_cli if "crypto-profiles" in c)
    assert {g.target_name for g in first.ike_gateways} == {g.target_name for g in second.ike_gateways}


def test_unified_api_preserves_nonsecret_candidate_and_holds_export():
    from fwmigrate.web import create_app

    source = """config system interface
 edit wan
  set type physical
  set ip 198.51.100.2 255.255.255.0
 next
 edit branch
  set type tunnel
  set interface wan
  set ip 0.0.0.0 0.0.0.0
 next
end
config vpn ipsec phase1-interface
 edit branch
  set type static
  set ip-version 4
  set interface wan
  set local-gw 0.0.0.0
  set remote-gw 198.51.100.1
  set ike-version 2
  set authmethod psk
  set proposal aes256-sha256
  set dhgrp 14
  set keylife 28800
  set mode-cfg disable
  set eap disable
  set xauthtype disable
  set ppk disable
  set network-overlay disable
  set passive-mode disable
  set add-route disable
  set dpd disable
  set transport udp
  set rekey enable
  set nattraversal enable
  set fragmentation enable
  set peertype any
  set psksecret "SECRET_CANARY"
 next
end
config vpn ipsec phase2-interface
 edit child
  set phase1name branch
  set encapsulation tunnel-mode
  set auto-negotiate disable
  set keepalive disable
  set add-route phase1
  set keylife-type seconds
  set pfs disable
  set keylifeseconds 3600
  set proposal aes256-sha256
  set replay enable
  set protocol 0
  set src-port 0
  set dst-port 0
  set src-addr-type subnet
  set dst-addr-type subnet
  set src-subnet 192.0.2.0 255.255.255.0
  set dst-subnet 203.0.113.0 255.255.255.0
 next
end
"""
    options = {
        json.dumps(["root", "vdom", "root", "vsys"], separators=(",", ":")): "vsys1",
        json.dumps(["root", "vdom", "root", "virtual_router"], separators=(",", ":")): "default",
        json.dumps(["root", "interface", "wan", "target_interface"], separators=(",", ":")): "ethernet1/1",
        json.dumps(["root", "interface", "wan", "target_zone"], separators=(",", ":")): "untrust",
        json.dumps(["root", "interface", "branch", "target_interface"], separators=(",", ":")): "tunnel.1",
    }
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    response = client.post("/api/conversion", json={
        "source": {"vendor": "fortigate", "source_text": source},
        "pair": "fortigate_to_palo_alto", "scope": "full", "options": options,
    })
    assert response.status_code == 201, response.get_json()
    result = response.get_json()
    candidates = [item for item in result["items"] if item.get("key", "").startswith("vpn-candidate:")]
    assert len(candidates) == 1, (result["mappings"], result["diagnostics"])
    assert candidates[0]["status"] == "needs_input"
    assert "SECRET_CANARY" not in json.dumps(result)
    cli = client.get(f"/api/conversion/{result['conversion_id']}/cli?revision=1").get_json()["commands"]
    assert any("ike-crypto-profiles" in line for line in cli)
    assert not any("ike gateway" in line or "tunnel.1" in line for line in cli)


def test_held_candidate_preserves_remote_address_and_management_completion():
    source, options = fixture()
    source.network.interfaces[1].ip = None
    source.network.interfaces[1].remote_ip = "192.0.2.2 255.255.255.255"
    source.network.interfaces[1].allowaccess = ["ping"]
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ipsec_tunnels) == 1
    actions = plan.ike_gateways[0].completion_actions
    assert any("IP omitted" in action for action in actions)
    assert any("192.0.2.2" in action for action in actions)
    assert any("allowaccess ping" in action for action in actions)
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["export_held"]
    assert not any("tunnel.1" in command or "ike gateway" in command for command in rendered.commands)


def test_tunnel_blocker_names_exact_unsupported_fields():
    source, options = fixture()
    source.network.interfaces[1].vrf = 2
    source.network.interfaces[1].raw_extra["example-field"] = "enabled"
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert not plan.ipsec_tunnels
    assert any("vrf" in issue.message and "example-field" in issue.message for issue in plan.issues)


def test_typed_remote_ip_review_metadata_is_not_an_extra_blocker():
    source, options = fixture()
    source.network.interfaces[1].remote_ip = "192.0.2.2 255.255.255.255"
    source.network.interfaces[1].raw_extra["remote-ip"] = source.network.interfaces[1].remote_ip
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ipsec_tunnels) == 1
    assert not any("tunnel.1" in command for command in PANSetRenderer().render(plan).commands)
    source.network.interfaces[1].raw_extra["remote-ip"] = "conflicting evidence"
    assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


def test_malformed_omitted_vpn_field_cannot_be_replaced_by_default():
    source, _ = fixture()
    child = source.vpn.ipsec_phase2[0]
    child.keylifeseconds = None
    child.raw_extra["unparsed_keylifeseconds"] = "invalid"
    assert resolve_vpn_field(child, "ipsec_phase2", "keylifeseconds", "7.4.6", complete_source=True) is None


def test_gateway_defaults_remain_provisional_without_holding_explicit_profiles():
    from types import SimpleNamespace
    source, options = fixture()
    source.vpn.ipsec_phase1[0].type = None
    source.vpn.ipsec_phase1[0].dpd = None
    derived = SimpleNamespace(topology=SimpleNamespace(fortios_version="7.4.6"))
    plan = FortiGateToPaloAltoPlanner().plan(source, derived, options)
    assert len(plan.ipsec_tunnels) == 1
    assert any("default" in action and "type" in action for action in plan.ike_gateways[0].completion_actions)
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["source_defaults_provisional"]
    assert any("ike-crypto-profiles" in c for c in rendered.commands)
    assert any("ipsec-crypto-profiles" in c for c in rendered.commands)
    assert not any("ike gateway" in c or "tunnel.1" in c for c in rendered.commands)


@pytest.mark.parametrize("version", ["7.4.6", "7.2.13"])
def test_omitted_local_gateway_is_only_a_provisional_candidate(version):
    from types import SimpleNamespace
    source, options = fixture()
    source.vpn.ipsec_phase1[0].local_gw = None
    derived = SimpleNamespace(topology=SimpleNamespace(fortios_version=version))
    plan = FortiGateToPaloAltoPlanner().plan(source, derived, options)
    assert len(plan.ipsec_tunnels) == 1
    assert any("local_gw" in action for action in plan.ike_gateways[0].completion_actions)
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["export_held"]
    assert any("ike-crypto-profiles" in c for c in rendered.commands)
    assert any("ipsec-crypto-profiles" in c for c in rendered.commands)
    assert not any("ike gateway" in c or "tunnel.1" in c for c in rendered.commands)
    source.vpn.ipsec_phase1[0].explicit_fields.add("local-gw")
    assert not FortiGateToPaloAltoPlanner().plan(source, derived, options).ipsec_tunnels


def test_static_net_device_and_disabled_save_password_stay_held():
    source, options = fixture()
    source.vpn.ipsec_phase1[0].net_device = "enable"
    source.vpn.ipsec_phase1[0].raw_extra["save-password"] = "disable"
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ipsec_tunnels) == 1
    assert any("net-device enabled" in action for action in plan.ike_gateways[0].completion_actions)
    assert not any("ike gateway" in c or "tunnel.1" in c for c in PANSetRenderer().render(plan).commands)
    source.vpn.ipsec_phase1[0].raw_extra["save-password"] = "enable"
    assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


def test_explicit_secondary_local_endpoint_and_auto_primary_candidate():
    from fwmigrate.vendors.fortigate.model.network.interface import FGInterfaceSecondaryIP
    source, options = fixture()
    source.network.interfaces[0].raw_extra["secondary-IP"] = "enable"
    source.network.interfaces[0].secondary_ips = [FGInterfaceSecondaryIP(id=1, ip="198.51.100.3 255.255.255.0")]
    source.vpn.ipsec_phase1[0].local_gw = "198.51.100.3"
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert plan.ike_gateways[0].local_address == "198.51.100.3"
    source.vpn.ipsec_phase1[0].local_gw = "0.0.0.0"
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert plan.ike_gateways[0].local_address == "198.51.100.2"
    assert any("Provisional primary-interface endpoint" in action for action in plan.ike_gateways[0].completion_actions)
    assert not any("ike gateway" in c or "tunnel.1" in c for c in PANSetRenderer().render(plan).commands)


def test_phase2_initiation_and_keepalive_are_held_completion_requirements():
    source, options = fixture()
    child = source.vpn.ipsec_phase2[0]
    child.auto_negotiate = "enable"
    child.keepalive = "enable"
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ipsec_tunnels) == 1
    actions = plan.ike_gateways[0].completion_actions
    assert any("auto-negotiate enabled" in action for action in actions)
    assert any("keepalive enabled" in action for action in actions)
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["export_held"]
    assert not any("ike gateway" in c or "tunnel.1" in c for c in rendered.commands)


@pytest.mark.parametrize("group", [2, 5])
def test_legacy_dh_is_preserved_not_exported_or_substituted(group):
    source, options = fixture()
    source.vpn.ipsec_phase1[0].dhgrp = [group]
    source.vpn.ipsec_phase2[0].pfs = "enable"
    source.vpn.ipsec_phase2[0].dhgrp = [group]
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ipsec_tunnels) == 1
    assert plan.ike_crypto_profiles[0].dh_groups == (f"group{group}",)
    assert plan.ipsec_crypto_profiles[0].dh_group == f"group{group}"
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["legacy_crypto_review_required"]
    assert not any("crypto-profiles" in c or "ike gateway" in c or "tunnel.1" in c for c in rendered.commands)
    invalid = replace(plan.ike_crypto_profiles[0], encryption=("unknown",))
    bad = replace(plan, ike_crypto_profiles=(invalid,))
    assert not PANSetRenderer().render(bad).report["vpn_candidates"]


def test_distinct_gateways_with_overlapping_selectors_remain_held_candidates():
    source, options = fixture()
    source.vpn.ipsec_phase1.append(source.vpn.ipsec_phase1[0].model_copy(update={
        "name": "backup", "remote_gw": "198.51.100.3"}))
    source.network.interfaces.append(source.network.interfaces[1].model_copy(update={"name": "backup"}))
    source.vpn.ipsec_phase2.append(source.vpn.ipsec_phase2[0].model_copy(update={
        "name": "backup-child", "phase1name": "backup"}))
    options = PANMigrationOptions(vdoms=options.vdoms, interfaces={"root": {
        **options.interfaces["root"], "backup": {"target_interface": "tunnel.2"}}})
    assert len(vpn_mapping_requirements(source, None)) == 2
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ipsec_tunnels) == 2
    assert all(any("Cross-tunnel selector overlap" in action for action in gw.completion_actions)
               for gw in plan.ike_gateways)
    rendered = PANSetRenderer().render(plan)
    assert len(rendered.report["vpn_candidates"]) == 2
    assert all(c["export_held"] for c in rendered.report["vpn_candidates"])
    assert not any("tunnel.1" in c or "tunnel.2" in c or "ike gateway" in c for c in rendered.commands)


def test_legacy_3des_preserved_in_held_candidate():
    source, options = fixture()
    source.vpn.ipsec_phase1[0].proposal = ["3des-sha1"]
    source.vpn.ipsec_phase2[0].proposal = ["3des-sha1"]
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert plan.ike_crypto_profiles[0].encryption == ("3des",)
    assert plan.ipsec_crypto_profiles[0].encryption == ("3des",)
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["legacy_crypto_review_required"]
    assert not any("crypto-profiles" in c or "ike gateway" in c or "tunnel.1" in c for c in rendered.commands)
    source.vpn.ipsec_phase1[0].proposal = ["3des-sha1", "aes256-sha256"]
    assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


def test_disabled_client_keepalive_does_not_block_static_vpn():
    source, options = fixture()
    source.vpn.ipsec_phase1[0].raw_extra["client-keep-alive"] = "disable"
    assert FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels
    source.vpn.ipsec_phase1[0].raw_extra["client-keep-alive"] = "enable"
    assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


@pytest.mark.parametrize("proposal, expected", [("aes128gcm", "aes-128-gcm"), ("aes256gcm", "aes-256-gcm")])
def test_esp_aead_candidate_preserves_gcm_authentication(proposal, expected):
    source, options = fixture()
    source.vpn.ipsec_phase2[0].proposal = [proposal]
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ipsec_tunnels) == 1
    profile = plan.ipsec_crypto_profiles[0]
    assert profile.encryption == (expected,)
    assert profile.authentication == ("none",)
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["export_held"]
    assert any(expected in c for c in rendered.commands)
    assert any("esp authentication [ none ]" in c for c in rendered.commands)
    assert not any("tunnel.1" in c or "ike gateway" in c for c in rendered.commands)
    bad = replace(plan, ipsec_crypto_profiles=(replace(profile, authentication=("sha256",)),))
    assert not PANSetRenderer().render(bad).report["vpn_candidates"]
    source.vpn.ipsec_phase2[0].proposal.append("aes256-sha256")
    assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


def test_named_group_and_range_expand_without_widening_or_enabling_forwarding():
    from fwmigrate.vendors.fortigate.model.objects.address import FGAddress, FGAddressGroup
    source, options = fixture()
    source.objects.addresses.extend([
        FGAddress(name="local-a", type="ipmask", subnet="192.0.2.0/25"),
        FGAddress(name="local-b", type="ipmask", subnet="192.0.2.128/25"),
    ])
    source.objects.address_groups.append(FGAddressGroup(name="local-group", members=["local-a", "local-b"]))
    child = source.vpn.ipsec_phase2[0]
    child.src_addr_type = "name"
    child.src_name = "local-group"
    child.dst_addr_type = "range"
    child.dst_start_ip = "203.0.113.1"
    child.dst_end_ip = "203.0.113.3"
    assert vpn_mapping_requirements(source, None) == (("root", "branch", "wan"),)
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ipsec_tunnels) == 1
    proxies = plan.ipsec_tunnels[0].proxy_ids
    assert {(p.local, p.remote) for p in proxies} == {
        (local, remote) for local in ("192.0.2.0/25", "192.0.2.128/25")
        for remote in ("203.0.113.1/32", "203.0.113.2/31")
    }
    assert any("selector granularity" in action for action in plan.ike_gateways[0].completion_actions)
    rendered = PANSetRenderer().render(plan)
    assert rendered.report["vpn_candidates"][0]["export_held"]
    assert not any("tunnel.1" in c or "ike gateway" in c for c in rendered.commands)
    source.objects.address_groups[0].members.append("local-group")
    assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


def test_unverified_esp_defaults_do_not_hold_independent_ike_profile():
    from types import SimpleNamespace
    source, options = fixture()
    source.vpn.ipsec_phase2[0].keylifeseconds = None
    derived = SimpleNamespace(topology=SimpleNamespace(fortios_version="7.4.6"))
    plan = FortiGateToPaloAltoPlanner().plan(source, derived, options)
    rendered = PANSetRenderer().render(plan)
    assert len(rendered.report["vpn_candidates"]) == 1
    assert rendered.report["vpn_candidates"][0]["export_held"]
    assert any("ike-crypto-profiles" in c for c in rendered.commands)
    assert not any("ipsec-crypto-profiles" in c or "ike gateway" in c or "tunnel.1" in c
                   for c in rendered.commands)


def test_unverified_ike_defaults_do_not_hold_independent_esp_profile():
    from types import SimpleNamespace
    source, options = fixture()
    source.vpn.ipsec_phase1[0].keylife = None
    derived = SimpleNamespace(topology=SimpleNamespace(fortios_version="7.4.6"))
    plan = FortiGateToPaloAltoPlanner().plan(source, derived, options)
    rendered = PANSetRenderer().render(plan)
    assert len(rendered.report["vpn_candidates"]) == 1
    assert rendered.report["vpn_candidates"][0]["export_held"]
    assert any("ipsec-crypto-profiles" in c for c in rendered.commands)
    assert not any("ike-crypto-profiles" in c or "ike gateway" in c or "tunnel.1" in c
                   for c in rendered.commands)


@pytest.mark.parametrize("side", ["src", "dst"])
def test_single_ip_selector_uses_only_explicit_start_ip(side):
    source, options = fixture()
    child = source.vpn.ipsec_phase2[0]
    setattr(child, f"{side}_addr_type", "ip")
    setattr(child, f"{side}_start_ip", "192.0.2.25")
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    proxy = plan.ipsec_tunnels[0].proxy_ids[0]
    assert getattr(proxy, "local" if side == "src" else "remote") == "192.0.2.25/32"
    for invalid in (None, "0.0.0.0", "::1", "192.0.2.0/24"):
        setattr(child, f"{side}_start_ip", invalid)
        assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


def test_duplicate_tunnel_interface_records_remain_blocked():
    source, options = fixture()
    source.network.interfaces.append(source.network.interfaces[1].model_copy())
    assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


def test_distinct_phase2_crypto_remote_domains_generate_held_split_candidates():
    source, options = fixture()
    source.vpn.ipsec_phase2.append(source.vpn.ipsec_phase2[0].model_copy(update={
        "name": "other", "proposal": ["aes128-sha256"], "dst_subnet": "198.51.100.0/24",
    }))
    assert vpn_mapping_requirements(source, None) == (("root", "branch", "wan"),)
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert len(plan.ike_gateways) == 1
    assert len(plan.ipsec_tunnels) == len(plan.ipsec_crypto_profiles) == 2
    assert len({t.interface for t in plan.ipsec_tunnels}) == 2
    assert len({t.crypto_profile for t in plan.ipsec_tunnels}) == 2
    assert {ref.source_name for t in plan.ipsec_tunnels for ref in t.source_contributors} == {"child", "other"}
    assert len(source.network.interfaces) == 2
    assert all(i.status.value == "MANUAL_REVIEW" for i in plan.interfaces if i.interface_family == "tunnel")
    rendered = PANSetRenderer().render(plan)
    assert len(rendered.report["vpn_candidates"]) == 2
    assert all(c["export_held"] for c in rendered.report["vpn_candidates"])
    assert not any("tunnel." in c or "ike gateway" in c for c in rendered.commands)
    # A numbered source interface cannot be automatically split.
    source.network.interfaces[1].ip = "192.0.2.1/30"
    assert not FortiGateToPaloAltoPlanner().plan(source, None, options).ipsec_tunnels


def test_phase2_split_target_allocation_is_deterministic():
    source, options = fixture()
    source.vpn.ipsec_phase2.append(source.vpn.ipsec_phase2[0].model_copy(update={
        "name": "other", "proposal": ["aes128-sha256"], "dst_subnet": "198.51.100.0/24",
    }))
    first = FortiGateToPaloAltoPlanner().plan(source, None, options)
    source.vpn.ipsec_phase2.reverse()
    second = FortiGateToPaloAltoPlanner().plan(source, None, options)
    assert [(t.target_name, t.interface, t.crypto_profile) for t in first.ipsec_tunnels] == [
        (t.target_name, t.interface, t.crypto_profile) for t in second.ipsec_tunnels]


def test_review_only_cli_is_disabled_and_separate_from_native_export():
    source, options = fixture()
    plan = FortiGateToPaloAltoPlanner().plan(source, None, options)
    rendered = PANSetRenderer().render(plan)
    preview = rendered.report["vpn_candidates"][0]["review_only_cli"]
    assert preview["status"] == "NOT_DEPLOYABLE"
    assert any("set network ike gateway" in c and c.endswith(" disabled yes") for c in preview["commands"])
    assert any("set network tunnel ipsec" in c and c.endswith(" disabled yes") for c in preview["commands"])
    assert any("set network interface tunnel units tunnel.1" == c for c in preview["commands"])
    assert not any("pre-shared-key" in c or "virtual-router" in c or "rulebase" in c for c in preview["commands"])
    assert not any("ike gateway" in c or "tunnel.1" in c for c in rendered.commands)


def test_vpn_diagnostics_consolidate_only_identical_parent_findings():
    from fwmigrate.conversion.contracts import ConversionDiagnostic, ConversionItem, ConversionItemStatus
    from fwmigrate.conversion.fortigate_to_palo_alto.capabilities import _consolidate_diagnostics
    key = "vpn-source:root:branch"
    item = ConversionItem(key=key, family="vpn", source_scope="root", source_kind="ipsec_phase1",
                          source_name="branch", target_kind="ipsec_tunnel", target_name="",
                          status=ConversionItemStatus.BLOCKED, reason="review")
    diagnostics = [ConversionDiagnostic(code="VPN_PHASE2_CRYPTO_CONFLICT", severity="warning",
                                        message="review", family="vpn", source_scope="root",
                                        source_name=name, dependencies=(key,))
                   for name in ("branch", "child", "child2")]
    merged = _consolidate_diagnostics([item], diagnostics)
    assert len(merged) == 1
    assert merged[0].source_name == "branch"
    assert merged[0].dependencies == (key,)


@pytest.mark.parametrize("version", ["7.2.13", "7.4.6"])
def test_recognized_native_backup_releases_documented_profiles_only(version):
    from types import SimpleNamespace

    source, options = fixture()
    source.vpn.ipsec_phase2[0].keylife_type = None
    source.vpn.ipsec_phase2[0].pfs = None
    source.vpn.ipsec_phase2[0].dhgrp = []
    source.vpn.ipsec_phase2[0].keylifeseconds = None
    derived = SimpleNamespace(topology=SimpleNamespace(fortios_version=version))
    planner = FortiGateToPaloAltoPlanner()
    provisional = PANSetRenderer().render(planner.plan(source, derived, options))
    assert provisional.report["vpn_candidates"][0]["source_defaults_provisional"]
    assert not any("ipsec-crypto-profiles" in c for c in provisional.commands)

    # Evidence for an unrelated VDOM cannot release this VPN's defaults.
    derived.native_backup_vdoms = ("other",)
    unrelated = PANSetRenderer().render(planner.plan(source, derived, options))
    assert unrelated.report["vpn_candidates"][0]["source_defaults_provisional"]

    derived.native_backup_vdoms = ("root",)
    plan = planner.plan(source, derived, options)
    profile = plan.ipsec_crypto_profiles[0]
    assert profile.dh_group == "group14"
    assert profile.lifetime_seconds == 43200
    rendered = PANSetRenderer().render(plan)
    candidate = rendered.report["vpn_candidates"][0]
    assert not candidate["source_defaults_provisional"]
    assert candidate["source_defaults_backup_inferred"]
    assert candidate["export_held"]
    assert any("ipsec-crypto-profiles" in c for c in rendered.commands)
    assert not any("ike gateway" in c or "tunnel.1" in c for c in rendered.commands)
    assert source.vpn.ipsec_phase2[0].pfs is None
    assert source.vpn.ipsec_phase2[0].keylifeseconds is None

    # Malformed explicit values remain unresolved even in a native backup.
    source.vpn.ipsec_phase2[0].explicit_fields.add("keylifeseconds")
    assert not planner.plan(source, derived, options).ipsec_tunnels


def test_retired_backup_confirmation_cannot_release_provisional_defaults():
    from types import SimpleNamespace

    source, options = fixture()
    source.vpn.ipsec_phase2[0].keylife_type = None
    stale = replace(options, conversion_settings={"vpn_source_backup_complete": True})
    assert "vpn_source_backup_complete" not in stale.conversion_settings
    derived = SimpleNamespace(topology=SimpleNamespace(fortios_version="7.4.6"))
    rendered = PANSetRenderer().render(FortiGateToPaloAltoPlanner().plan(source, derived, stale))
    assert rendered.report["vpn_candidates"][0]["source_defaults_provisional"]
    assert not any("ipsec-crypto-profiles" in c for c in rendered.commands)


def test_native_backup_evidence_does_not_allow_unknown_firmware_defaults():
    from types import SimpleNamespace

    source, options = fixture()
    source.vpn.ipsec_phase2[0].keylife_type = None
    derived = SimpleNamespace(topology=SimpleNamespace(fortios_version="unknown"),
                              native_backup_vdoms=("root",))
    assert not FortiGateToPaloAltoPlanner().plan(source, derived, options).ipsec_tunnels


def test_record_scoped_native_defaults_do_not_require_whole_vdom_recognition():
    from types import SimpleNamespace

    source, options = fixture()
    child = source.vpn.ipsec_phase2[0]
    child.keylife_type = None
    derived = SimpleNamespace(topology=SimpleNamespace(fortios_version="7.4.6"),
                              native_backup_vdoms=(),
                              vpn_snapshot_records=(("root", "ipsec_phase2", child.name),))
    rendered = PANSetRenderer().render(FortiGateToPaloAltoPlanner().plan(source, derived, options))
    assert rendered.report["vpn_candidates"][0]["source_defaults_backup_inferred"]
    assert any("ipsec-crypto-profiles" in c for c in rendered.commands)
    assert not any("ike gateway" in c or "tunnel.1" in c for c in rendered.commands)
    derived.vpn_snapshot_records = (("other", "ipsec_phase2", child.name),)
    rendered = PANSetRenderer().render(FortiGateToPaloAltoPlanner().plan(source, derived, options))
    assert rendered.report["vpn_candidates"][0]["source_defaults_provisional"]
    assert not any("ipsec-crypto-profiles" in c for c in rendered.commands)
