"""Domain rules for switching references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from ..models import ReferenceKind


def enumerate_switch_port_policies(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    index = builder.index
    check = builder.check
    for port_policy in config.switching.switch_port_policies:
        builder.set_source(port_policy)
        if port_policy.qos_policy and index.objects.get(
            ReferenceKind.SWITCH_QOS_POLICY
        ):
            check(
                source_kind="switch_port_policy",
                vdom=port_policy.vdom,
                source_name=port_policy.name,
                source_field="qos_policy",
                names=(port_policy.qos_policy,),
                kinds=(ReferenceKind.SWITCH_QOS_POLICY,),
            )
        if port_policy.vlan_policy and index.objects.get(
            ReferenceKind.SWITCH_VLAN_POLICY
        ):
            check(
                source_kind="switch_port_policy",
                vdom=port_policy.vdom,
                source_name=port_policy.name,
                source_field="vlan_policy",
                names=(port_policy.vlan_policy,),
                kinds=(ReferenceKind.SWITCH_VLAN_POLICY,),
            )
        if port_policy.user_group and index.objects.get(ReferenceKind.USER_GROUP):
            check(
                source_kind="switch_port_policy",
                vdom=port_policy.vdom,
                source_name=port_policy.name,
                source_field="user_group",
                names=port_policy.user_group,
                kinds=(ReferenceKind.USER_GROUP,),
            )


def enumerate_managed_switches(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    index = builder.index
    check = builder.check
    for sw in config.switching.managed_switches:
        builder.set_source(sw)
        for port in sw.ports:
            builder.set_source(port, parent=sw)
            if port.lldp_profile and index.objects.get(
                ReferenceKind.SWITCH_LLDP_PROFILE
            ):
                check(
                    source_kind="managed_switch_port",
                    vdom=sw.vdom,
                    source_name=f"{sw.switch_id}:{port.port_name}",
                    source_field="lldp_profile",
                    names=(port.lldp_profile,),
                    kinds=(ReferenceKind.SWITCH_LLDP_PROFILE,),
                )
            if port.qos_policy and index.objects.get(ReferenceKind.SWITCH_QOS_POLICY):
                check(
                    source_kind="managed_switch_port",
                    vdom=sw.vdom,
                    source_name=f"{sw.switch_id}:{port.port_name}",
                    source_field="qos_policy",
                    names=(port.qos_policy,),
                    kinds=(ReferenceKind.SWITCH_QOS_POLICY,),
                )
            if port.port_security_policy and index.objects.get(
                ReferenceKind.SWITCH_PORT_POLICY
            ):
                check(
                    source_kind="managed_switch_port",
                    vdom=sw.vdom,
                    source_name=f"{sw.switch_id}:{port.port_name}",
                    source_field="port_security_policy",
                    names=(port.port_security_policy,),
                    kinds=(ReferenceKind.SWITCH_PORT_POLICY,),
                )
