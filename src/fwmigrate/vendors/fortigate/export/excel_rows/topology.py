"""FortiGate Excel row builders for wireless, managed switches, FortiLink, and NAC."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Iterator, Sequence

from ...relationships.topology.managed_switches import port_identity
from ...relationships.references import ReferenceKind
from ...relationships.references.resolver import resolve_scoped_reference
from ...relationships.references.rules.switching import resolve_switch_8021x_refs
from ...security.extraction import sanitize_source_attributes
from ..excel_common import _add_analysis_status, _additional_settings, _model_rows

if TYPE_CHECKING:
    from ..excel import _ExcelContext


def _switch_8021x_rows(context: _ExcelContext, headers: Sequence[str]):
    for item in context.config.switching.switch_8021x_policies:
        yield {"Name": item.name, "VDOM": item.vdom, "User Groups": item.user_group,
               "Guest VLAN": item.guest_vlan, "Auth Fail VLAN": item.auth_fail_vlan,
               "Timeout VLAN": item.authserver_timeout_vlan, "MAC Auth Bypass": item.mac_auth_bypass,
               "Open Auth": item.open_auth, "EAP Pass Through": item.eap_passthru,
               "Reference Resolution": resolve_switch_8021x_refs(context.derived.references, item),
               "Additional Settings": _additional_settings(item)}


def _switch_local_access_rows(context: _ExcelContext, headers: Sequence[str]):
    for item in context.config.switching.switch_local_access_policies:
        yield {"Name": item.name, "VDOM": item.vdom, "Management Access": item.mgmt_allowaccess,
               "Internal Access": item.internal_allowaccess, "Additional Settings": _additional_settings(item)}


def _switch_lldp_rows(context: _ExcelContext, headers: Sequence[str]):
    for item in context.config.switching.switch_lldp_profiles:
        yield {
            "Name": item.name, "VDOM": item.vdom, "MED TLVs": item.med_tlvs,
            "Auto ISL": item.auto_isl, "Auto ISL Hello Timer": item.auto_isl_hello_timer,
            "Auto ISL Receive Timeout": item.auto_isl_receive_timeout,
            "Auto ISL Port Group": item.auto_isl_port_group,
            "Additional Settings": _additional_settings(item),
        }


def _switch_qos_rows(context: _ExcelContext, headers: Sequence[str]):
    for item in context.config.switching.switch_qos_policies:
        yield {
            "Name": item.name, "VDOM": item.vdom, "Default CoS": item.default_cos,
            "Queue Policy": item.queue_policy, "Additional Settings": _additional_settings(item),
        }


def _switch_vlan_rows(context: _ExcelContext, headers: Sequence[str]):
    for item in context.config.switching.switch_vlan_policies:
        yield {
            "Name": item.name, "VDOM": item.vdom, "Description": item.description,
            "FortiLink": item.fortilink, "VLAN": item.vlan,
            "Allowed VLANs": item.allowed_vlans, "Untagged VLANs": item.untagged_vlans,
            "Allowed VLANs All": item.allowed_vlans_all, "Discard Mode": item.discard_mode,
            "Additional Settings": _additional_settings(item),
        }


def _wifi_ssid_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.wireless.wireless_vaps, headers,
        {"Name": "name", "SSID": "ssid", "Status": "status", "Local Bridging": "local_bridging", "Security": "security", "Encrypt": "encrypt", "Auth": "auth", "Passphrase Configured": "passphrase_configured", "RADIUS Server": "radius_server", "User Groups": "usergroup", "Schedule": "schedule", "VLAN ID": "vlanid", "VDOM": "vdom"},
        domains=("wireless_vap",),
    )


def _managed_fortiap_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.wireless.wireless_wtps, headers,
        {"WTP ID": "wtp_id", "Name": "name", "WTP Profile": "wtp_profile", "Admin": "admin", "Location": "location", "WAN Port Mode": "wan_port_mode", "Override Allowaccess": "override_allowaccess", "Comments": "comment", "VDOM": "vdom"},
        domains=("wireless_wtp",),
    )


def _fortiap_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.wireless.wtp_profiles, headers,
        {"Name": "name", "Platform": "platform", "AP Country": "ap_country", "DTLS Policy": "dtls_policy", "LED State": "led_state", "Comments": "comment", "VDOM": "vdom"},
        domains=("wtp_profile",),
    )


def _wids_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.wireless.wids_profiles, headers,
        {"Name": "name", "Rogue AP Detection": "ap_scan", "Sensor Mode": "sensor_mode", "Passive Scan": "ap_scan_passive", "Comments": "comment", "VDOM": "vdom"},
        domains=("wids_profile",),
    )


def _managed_switch_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.switching.managed_switches, headers,
        {"Switch ID": "switch_id", "Name": "name", "Switch Group": "switch_group", "Status": "status", "Platform": "platform", "Serial": "sn", "Firmware Version": "firmware_provision_version", "Version": "version", "Directly Connected": "directly_connected", "Switch Profile": "switch_profile", "Port Count": lambda item: len(item.ports), "Description": "description", "VDOM": "vdom"},
        domains=("managed_switch",),
    )


def _managed_switch_port_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    topology_by_identity = {item.identity: item for item in context.derived.managed_switch_topology.ports}
    for switch in context.config.switching.managed_switches:
        for port in switch.ports:
            topology = topology_by_identity.get(port_identity(switch, port))
            vlan_relationships = topology.vlan_relationships if topology else ()
            row = {
                "Switch ID": switch.switch_id, "Switch Name": switch.name,
                "Port": port.port_name, "Port Owner": port.port_owner,
                "Port Number": port.port_number,
                "Topology Identity": topology.identity if topology else port_identity(switch, port),
                "Port Type": port.type,
                "Trunk Members": list(topology.trunk_members) if topology else [],
                "Trunk Member Of": list(topology.trunk_member_of) if topology else [],
                "VLAN Relationships": [
                    f"{edge.relationship_type}: {edge.configured_name} -> {edge.target_id or edge.resolution}"
                    + (f" (FortiLink {edge.fortilink_interface}, VLAN ID {edge.target_vlan_id})"
                       if edge.resolution == "Resolved" else "")
                    for edge in vlan_relationships
                ],
                "MCLAG Enabled": port.mclag,
                "MCLAG Peer Identities": list(topology.mclag_peer_ids) if topology else [],
                "ISL Local Trunk": port.isl_local_trunk_name,
                "ISL Peer Device": port.isl_peer_device_name,
                "ISL Peer Serial": port.isl_peer_device_sn,
                "ISL Peer Port": port.isl_peer_port_name,
                "FortiGate Peer Device": port.fgt_peer_device_name,
                "FortiGate Peer Port": port.fgt_peer_port_name,
                "Relationship Issues": list(topology.issues) if topology else [],
                "FortiLink Port": port.fortilink_port,
                "Trunk": port.trunk, "Access Mode": port.access_mode,
                "VLAN": port.vlan, "Allowed VLANs": port.allowed_vlans,
                "Untagged VLANs": port.untagged_vlans,
                "MCLAG ICL Port Evidence": port.mclag_icl_port,
                "P2P Port Evidence": port.p2p_port,
                "Stacking Port Evidence": port.stacking_port,
                "Status": port.status, "Speed": port.speed,
                "PoE Status": port.poe_status, "LLDP Profile": port.lldp_profile,
                "VDOM": switch.owner_vdom or switch.vdom,
                "Source Explicit Fields": sorted(port.explicit_fields),
                "Additional Settings": sanitize_source_attributes(port.raw_extra),
            }
            _add_analysis_status(
                row, context, vdom=row["VDOM"], names=(switch.switch_id, port.port_name),
                domains=("managed_switch",),
                extra_reasons=topology.issues if topology else (),
            )
            yield row


def _managed_switch_relationship_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for edge in context.derived.managed_switch_topology.edges:
        row = {
            "Source Identity": edge.source_id,
            "Relationship": edge.relationship_type,
            "Configured Reference": edge.configured_name,
            "Target Identity": edge.target_id,
            "Resolution": edge.resolution,
            "Evidence": edge.evidence,
            "FortiLink Interface": edge.fortilink_interface,
            "Target VLAN ID": edge.target_vlan_id,
            "Operational Status": edge.operational_status,
            "VDOM": edge.vdom,
        }
        yield row


def _fortilink_settings_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.switching.fortilink_settings:
        row = {
            "Name": item.name, "FortiLink Interface": item.fortilink,
            "Interface Resolution": (
                "Scope not established" if item.vdom is None else
                resolve_scoped_reference(context.derived.references, kind=ReferenceKind.INTERFACE, vdom=item.vdom, name=item.fortilink)[0]
            ),
            "Relationship Evidence": "explicit switch-controller fortilink-settings binding",
            "Inactive Timer": item.inactive_timer, "Link Down Flush": item.link_down_flush,
            "Onboarding VLAN": item.nac_ports.onboarding_vlan if item.nac_ports else None,
            "LAN Segment": item.nac_ports.lan_segment if item.nac_ports else None,
            "NAC LAN Interface": item.nac_ports.nac_lan_interface if item.nac_ports else None,
            "NAC Segment VLANs": item.nac_ports.nac_segment_vlans if item.nac_ports else [],
            "NAC Parent Key": item.nac_ports.parent_key if item.nac_ports else None,
            "NAC Member Change": item.nac_ports.member_change if item.nac_ports else None,
            "VDOM": item.vdom, "Source Explicit Fields": sorted(item.explicit_fields),
            "Additional Settings": sanitize_source_attributes(item.raw_extra),
        }
        _add_analysis_status(row, context, vdom=item.vdom, names=(item.name, item.fortilink or ""), domains=("fortilink_settings",))
        yield row


def _switch_port_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.switching.switch_port_policies, headers,
        {"Name": "name", "User Groups": "user_group", "Guest VLAN": "guest_vlan", "Guest Auth Delay": "guest_auth_delay", "MAC Auth Bypass": "mac_auth_bypass", "EAP Pass Through": "eap_passthru", "Override RADIUS": "radius_timeout_overwrite", "FortiLink": "fortilink", "QoS Policy": "qos_policy", "VLAN Policy": "vlan_policy", "Bounce Port Link": "bounce_port_link", "Description": "description", "VDOM": "vdom"},
        domains=("switch_port_policy",),
    )


def _nac_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.identity.nac_policies, headers,
        {"Name": "name", "Category": "category", "HW Vendor": "hw_vendor", "MAC": "mac", "OS": "os", "Assign VLAN": "assign_vlan", "Matched Devices": "matched_devices", "Switch Group": "switch_group", "User Group": "user_group", "Status": "status", "Description": "description", "VDOM": "vdom"},
        domains=("nac_policy",),
    )
