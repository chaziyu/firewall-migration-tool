"""FortiGate selected section extractors (network)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ...model.system.dns import FGDNSDatabase, FGDNSDatabaseEntry
from ...model.identity.nac import FGNACPolicy
from ...model.network.sdn import FGSDNProxy
from ...model.routing.bgp import FGBGPSettings, FGBGPNeighbor, FGBGPNetwork, FGBGPRedistribute
from ...model.routing.ospf import FGOSPFSettings, FGOSPFArea, FGOSPFInterface, FGOSPFNetwork, FGOSPFRedistribute
from ...model.routing.policy_route import FGPolicyRoute
from ...model.routing.filters import FGPrefixList, FGPrefixListRule, FGRouteMap, FGRouteMapRule, FGASPathList, FGASPathListRule, FGCommunityList, FGCommunityListRule
from ...model.routing.multicast import FGRouterMulticast, FGMulticastInterface
from ...model.network.ipam import FGSystemIPAM, FGIPAMPool, FGIPAMRule, FGIPAMExclusion
from ...model.network.fortiextender import FGFortiExtender
from ...model.wireless.controller import FGWirelessVAP, FGWirelessWTP
from ...model.wireless.profiles import FGWirelessWTPProfile, FGWirelessWTPProfilePlatform
from ...model.switching.managed_switch import FGManagedSwitch, FGManagedSwitchPort
from ...model.switching.fortilink import FGFortiLinkSettings, FGFortiLinkNACPorts
from ...model.network.dhcp_ipv6 import FGDHCPv6Server, FGDHCPv6Range, FGDHCPv6PrefixRange, FGDHCPv6Option
from ...model.switching.local_switch import FGVirtualSwitch, FGVirtualSwitchPort
from ...nodes import ConfigNode
from ...model.common.scope import source_scope
from ..common import (
    evaluate_config, evaluate_edit, evaluate_edit_sequence, get_child_config,
    iter_grouped_section_edits, iter_section_configs, iter_section_edits, source_model_kwargs,
)

if TYPE_CHECKING:
    pass


from .shared import (
    _assign_numeric_id,
    _has_config_evidence,
    _secret_present,
)


def _extract_sdn_proxy(tree, config):
    path = "system sdn-proxy"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGSDNProxy, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["password_configured"] = _secret_present(source.edit, "password")
        values["raw_extra"].pop("password", None)
        config.network.sdn_proxies.append(FGSDNProxy(**values))

def _extract_system_ipam(tree, config):
    path = "system ipam"
    groups = {}
    for source in iter_section_configs(tree, path):
        groups.setdefault((source.cli_scope, source.vdom), []).append(source.config)
    combined_configs = []
    for (cli_scope, vdom), blocks in groups.items():
        combined = ConfigNode(name=path, commands=[command for block in blocks for command in block.commands])
        combined_configs.append(combined)
        values = source_model_kwargs(evaluate_config(path, combined), model_type=FGSystemIPAM, vdom=vdom, source_scope=source_scope(cli_scope, vdom))
        for section, model, field in (("pools", FGIPAMPool, "pools"), ("rules", FGIPAMRule, "rules")):
            grouped = {}
            for block in blocks:
                for child in block.children:
                    if child.name == section:
                        for edit in child.edits:
                            grouped.setdefault(edit.name, []).append(edit)
            for name, edits in grouped.items():
                attrs = source_model_kwargs(evaluate_edit_sequence(f"{path} {section}", edits), model_type=model, name=name)
                if section == "pools":
                    exclusions = {}
                    for edit in edits:
                        for child in edit.children:
                            if child.name == "exclude":
                                for subedit in child.edits:
                                    exclusions.setdefault(subedit.name, []).append(subedit)
                    for subname, subedits in exclusions.items():
                        sub = source_model_kwargs(evaluate_edit_sequence(f"{path} pools exclude", subedits), model_type=FGIPAMExclusion)
                        _assign_numeric_id(sub, subname)
                        attrs.setdefault("exclusions", []).append(FGIPAMExclusion(**sub))
                values.setdefault(field, []).append(model(**attrs))
        config.network.ipam_settings.append(FGSystemIPAM(**values))

def _extract_router_bgp(tree, config):
    path = "router bgp"
    for source in iter_section_configs(tree, path):
        if not _has_config_evidence(source.config):
            continue
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(
            evaluation, model_type=FGBGPSettings, vdom=source.vdom,
            field_map={"as": "bgp_as"},
            source_scope=source.source_scope, source_parents=source.parent_objects)
        for child_name, field_name, sub_path in (
            ("neighbor", "neighbors", f"{path} neighbor"),
            ("neighbor-group", "neighbor_groups", f"{path} neighbor-group"),
        ):
            child = get_child_config(source.config, child_name)
            if child is not None:
                values[field_name] = []
                for edit in child.edits:
                    child_eval = evaluate_edit(sub_path, edit)
                    child_values = source_model_kwargs(child_eval, model_type=FGBGPNeighbor)
                    child_values["ip"] = edit.name
                    child_values["password_configured"] = _secret_present(edit, "password")
                    child_values["raw_extra"].pop("password", None)
                    values[field_name].append(FGBGPNeighbor(**child_values))
        for child_name, field_name, sub_path in (
            ("network", "networks", f"{path} network"),
            ("network6", "networks6", f"{path} network6"),
        ):
            child = get_child_config(source.config, child_name)
            if child is not None:
                values[field_name] = []
                for edit in child.edits:
                    child_eval = evaluate_edit(sub_path, edit)
                    child_values = source_model_kwargs(child_eval, model_type=FGBGPNetwork)
                    _assign_numeric_id(child_values, edit.name)
                    values[field_name].append(FGBGPNetwork(**child_values))
        for child_name, field_name, sub_path in (
            ("redistribute", "redistribute", f"{path} redistribute"),
            ("redistribute6", "redistribute6", f"{path} redistribute6"),
        ):
            child = get_child_config(source.config, child_name)
            if child is not None:
                values[field_name] = []
                for edit in child.edits:
                    child_eval = evaluate_edit(sub_path, edit)
                    child_values = source_model_kwargs(child_eval, model_type=FGBGPRedistribute, name=edit.name)
                    values[field_name].append(FGBGPRedistribute(**child_values))
        config.routing.bgp_settings.append(FGBGPSettings(**values))

def _extract_router_ospf(tree, config):
    path = "router ospf"
    for source in iter_section_configs(tree, path):
        if not _has_config_evidence(source.config):
            continue
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGOSPFSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        area_cfg = get_child_config(source.config, "area")
        if area_cfg is not None:
            values["areas"] = []
            for edit in area_cfg.edits:
                child_eval = evaluate_edit(f"{path} area", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGOSPFArea)
                child_values["id"] = edit.name
                values["areas"].append(FGOSPFArea(**child_values))
        intf_cfg = get_child_config(source.config, "ospf-interface")
        if intf_cfg is not None:
            values["ospf_interfaces"] = []
            for edit in intf_cfg.edits:
                child_eval = evaluate_edit(f"{path} ospf-interface", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGOSPFInterface, name=edit.name)
                child_values["auth_key_configured"] = _secret_present(edit, "authentication-key")
                child_values["raw_extra"].pop("authentication-key", None)
                values["ospf_interfaces"].append(FGOSPFInterface(**child_values))
        net_cfg = get_child_config(source.config, "network")
        if net_cfg is not None:
            values["networks"] = []
            for edit in net_cfg.edits:
                child_eval = evaluate_edit(f"{path} network", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGOSPFNetwork)
                _assign_numeric_id(child_values, edit.name)
                values["networks"].append(FGOSPFNetwork(**child_values))
        redist_cfg = get_child_config(source.config, "redistribute")
        if redist_cfg is not None:
            values["redistribute"] = []
            for edit in redist_cfg.edits:
                child_eval = evaluate_edit(f"{path} redistribute", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGOSPFRedistribute, name=edit.name)
                values["redistribute"].append(FGOSPFRedistribute(**child_values))
        config.routing.ospf_settings.append(FGOSPFSettings(**values))

def _extract_policy_routes(tree, config, path: str, address_family: str):
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGPolicyRoute, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["address_family"] = address_family
        _assign_numeric_id(values, source.edit.name, "seq_num")
        config.routing.policy_routes.append(FGPolicyRoute(**values))

def _extract_prefix_lists(tree, config, path: str, address_family: str):
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGPrefixList, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["address_family"] = address_family
        rule_cfg = get_child_config(source.edit, "rule")
        if rule_cfg is not None:
            values["rules"] = []
            for edit in rule_cfg.edits:
                child_eval = evaluate_edit(f"{path} rule", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGPrefixListRule)
                _assign_numeric_id(child_values, edit.name)
                values["rules"].append(FGPrefixListRule(**child_values))
        config.routing.prefix_lists.append(FGPrefixList(**values))

def _extract_route_maps(tree, config):
    path = "router route-map"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGRouteMap, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        rule_cfg = get_child_config(source.edit, "rule")
        if rule_cfg is not None:
            values["rules"] = []
            for edit in rule_cfg.edits:
                child_eval = evaluate_edit(f"{path} rule", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGRouteMapRule)
                _assign_numeric_id(child_values, edit.name)
                values["rules"].append(FGRouteMapRule(**child_values))
        config.routing.route_maps.append(FGRouteMap(**values))

def _extract_aspath_lists(tree, config):
    path = "router aspath-list"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGASPathList, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        rule_cfg = get_child_config(source.edit, "rule")
        if rule_cfg is not None:
            values["rules"] = []
            for edit in rule_cfg.edits:
                child_eval = evaluate_edit(f"{path} rule", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGASPathListRule)
                _assign_numeric_id(child_values, edit.name)
                values["rules"].append(FGASPathListRule(**child_values))
        config.routing.as_path_lists.append(FGASPathList(**values))

def _extract_community_lists(tree, config):
    path = "router community-list"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGCommunityList, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        rule_cfg = get_child_config(source.edit, "rule")
        if rule_cfg is not None:
            values["rules"] = []
            for edit in rule_cfg.edits:
                child_eval = evaluate_edit(f"{path} rule", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGCommunityListRule)
                _assign_numeric_id(child_values, edit.name)
                values["rules"].append(FGCommunityListRule(**child_values))
        config.routing.community_lists.append(FGCommunityList(**values))

def _extract_router_multicast(tree, config):
    path = "router multicast"
    for source in iter_section_configs(tree, path):
        if not _has_config_evidence(source.config):
            continue
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGRouterMulticast, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        intf_cfg = get_child_config(source.config, "interface")
        if intf_cfg is not None:
            values["interfaces"] = []
            for edit in intf_cfg.edits:
                child_eval = evaluate_edit(f"{path} interface", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGMulticastInterface, name=edit.name)
                values["interfaces"].append(FGMulticastInterface(**child_values))
        config.routing.router_multicast.append(FGRouterMulticast(**values))

def _extract_fortiextenders(tree, config):
    path = "extender-controller extender"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFortiExtender, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["login_password_configured"] = _secret_present(source.edit, "login-password")
        values["raw_extra"].pop("login-password", None)
        config.network.fortiextenders.append(FGFortiExtender(**values))

def _extract_dhcp6_servers(tree, config):
    path = "system dhcp6 server"
    for source in iter_section_edits(tree, path):
        values = source_model_kwargs(
            evaluate_edit(path, source.edit), model_type=FGDHCPv6Server, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        _assign_numeric_id(values, source.edit.name)
        for child_name, field, model_type in (
            ("ip-range", "ip_ranges", FGDHCPv6Range),
            ("prefix-range", "prefix_ranges", FGDHCPv6PrefixRange),
            ("options", "options", FGDHCPv6Option),
        ):
            child = get_child_config(source.edit, child_name)
            if child is None:
                continue
            rows = []
            for edit in child.edits:
                item = source_model_kwargs(
                    evaluate_edit(f"{path} {child_name}", edit), model_type=model_type,
                )
                _assign_numeric_id(item, edit.name)
                rows.append(model_type(**item))
            values[field] = rows
        config.network.dhcp_servers.append(FGDHCPv6Server(**values))

def _extract_virtual_switches(tree, config):
    path = "system virtual-switch"
    for source in iter_section_edits(tree, path):
        values = source_model_kwargs(
            evaluate_edit(path, source.edit), model_type=FGVirtualSwitch,
            name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        ports = get_child_config(source.edit, "port")
        if ports is not None:
            values["ports"] = []
            for edit in ports.edits:
                port_values = source_model_kwargs(
                    evaluate_edit(f"{path} port", edit), model_type=FGVirtualSwitchPort,
                    name=edit.name,
                )
                values["ports"].append(FGVirtualSwitchPort(**port_values))
        config.switching.virtual_switches.append(FGVirtualSwitch(**values))

def _extract_wireless_vaps(tree, config):
    path = "wireless-controller vap"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGWirelessVAP, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["passphrase_configured"] = _secret_present(source.edit, "passphrase") or _secret_present(source.edit, "key")
        values["raw_extra"].pop("passphrase", None)
        values["raw_extra"].pop("key", None)
        config.wireless.wireless_vaps.append(FGWirelessVAP(**values))

def _extract_wireless_wtps(tree, config):
    path = "wireless-controller wtp"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGWirelessWTP, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["wtp_id"] = source.edit.name
        values["login_passwd_configured"] = _secret_present(source.edit, "login-passwd")
        values["raw_extra"].pop("login-passwd", None)
        config.wireless.wireless_wtps.append(FGWirelessWTP(**values))

def _extract_nac_settings(tree, config):
    path = "switch-controller nac-settings"
    for source in iter_section_configs(tree, path):
        if source.config.edits:
            for edit in source.config.edits:
                evaluation = evaluate_edit(path, edit)
                values = source_model_kwargs(evaluation, model_type=FGNACPolicy, name=edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=edit.name)
                values["source_path"] = path
                config.identity.nac_policies.append(FGNACPolicy(**values))
        elif source.config.commands:
            evaluation = evaluate_config(path, source.config)
            values = source_model_kwargs(evaluation, model_type=FGNACPolicy, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
            values["name"] = values.get("name") or "nac-settings"
            values["source_path"] = path
            config.identity.nac_policies.append(FGNACPolicy(**values))

def _extract_wtp_profiles(tree, config):
    path = "wireless-controller wtp-profile"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGWirelessWTPProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["login_passwd_configured"] = _secret_present(source.edit, "login-passwd")
        values["raw_extra"].pop("login-passwd", None)
        platform_cfg = get_child_config(source.edit, "platform")
        if platform_cfg is not None:
            platform_eval = evaluate_config(f"{path} platform", platform_cfg)
            platform_values = source_model_kwargs(platform_eval, model_type=FGWirelessWTPProfilePlatform)
            values["platform_config"] = FGWirelessWTPProfilePlatform(**platform_values)
            if values.get("platform") is None and platform_values.get("type") is not None:
                values["platform"] = platform_values["type"]
        config.wireless.wtp_profiles.append(FGWirelessWTPProfile(**values))

def _extract_managed_switches(tree, config):
    path = "switch-controller managed-switch"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGManagedSwitch, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["switch_id"] = source.edit.name
        ports_cfg = get_child_config(source.edit, "ports")
        if ports_cfg is not None:
            values["ports"] = []
            for edit in ports_cfg.edits:
                child_eval = evaluate_edit(f"{path} ports", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGManagedSwitchPort)
                child_values["port_name"] = edit.name
                child_values["switch_id"] = source.edit.name
                values["ports"].append(FGManagedSwitchPort(**child_values))
        config.switching.managed_switches.append(FGManagedSwitch(**values))

def _extract_fortilink_settings(tree, config):
    path = "switch-controller fortilink-settings"
    for source in iter_section_edits(tree, path):
        values = source_model_kwargs(
            evaluate_edit(path, source.edit),
            model_type=FGFortiLinkSettings,
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        nac_ports_cfg = get_child_config(source.edit, "nac-ports")
        if nac_ports_cfg is not None:
            nac_evaluation = evaluate_config(f"{path} nac-ports", nac_ports_cfg)
            values["nac_ports"] = FGFortiLinkNACPorts(**source_model_kwargs(
                nac_evaluation, model_type=FGFortiLinkNACPorts,
            ))
        config.switching.fortilink_settings.append(FGFortiLinkSettings(**values))

def _extract_dns_databases(tree, config):
    path = "system dns-database"
    for source, edits in iter_grouped_section_edits(tree, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(evaluation, model_type=FGDNSDatabase, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        entries: list[FGDNSDatabaseEntry] = []
        for edit in edits:
            for child in edit.children:
                if child.name != "dns-entry":
                    continue
                for entry_edit in child.edits:
                    entry_eval = evaluate_edit(f"{path} dns-entry", entry_edit)
                    entry_vals = source_model_kwargs(entry_eval, model_type=FGDNSDatabaseEntry)
                    _assign_numeric_id(entry_vals, entry_edit.name)
                    entries.append(FGDNSDatabaseEntry(**entry_vals))
        values["dns_entries"] = entries
        config.system.dns_databases.append(FGDNSDatabase(**values))
