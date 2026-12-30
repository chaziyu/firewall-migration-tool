"""Vendor-native cisco_ftd source models."""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from .objects.address import CiscoFTDNetworkAddress, CiscoFTDNetworkAddressOverride, CiscoFTDNetworkGroup
from .network.dhcp import CiscoFTDDHCPRelaySettings, CiscoFTDDHCPServer
from .system.identity import CiscoFTDFMCUser, CiscoFTDFMCUserRole, CiscoFTDLocalRealmUser, CiscoFTDRealm, CiscoFTDRealmUser, CiscoFTDRealmUserGroup
from .vpn.remote_access import CiscoFTDAddressPool, CiscoFTDGroupPolicy, CiscoFTDLDAPAttributeMap, CiscoFTDRAVPNAddressAssignmentSettings, CiscoFTDRAVPNConnectionProfile, CiscoFTDRAVPNIPsecCryptoMap, CiscoFTDRAVPNIPsecSettings, CiscoFTDRAVPNLoadBalanceSettings, CiscoFTDRAVPNPolicy, CiscoFTDSecureClientSettings
from .vpn.site_to_site import CiscoFTDS2SAdvancedSettings, CiscoFTDS2SIKESettings, CiscoFTDS2SIPsecSettings, CiscoFTDS2SVPNEndpoint, CiscoFTDS2SVPNTopology
from .vpn.crypto import CiscoFTDIKEPolicy, CiscoFTDIPsecProposal
from .vpn.pki import CiscoFTDCertificate, CiscoFTDCertificateEnrollment, CiscoFTDCertificateMap
from .policies.inspection import CiscoFTDDNSPolicy, CiscoFTDDecryptionPolicy, CiscoFTDIntrusionPolicy, CiscoFTDIntrusionRuleBehavior, CiscoFTDIntrusionRuleGroup, CiscoFTDIntrusionRuleOverride
from .network.interface import CiscoFTDDeviceInterface, CiscoFTDInterface, CiscoFTDInterfaceGroup, CiscoFTDInterfaceSource, CiscoFTDSecurityZone, CiscoFTDStaticRoute
from .system.management import CiscoFTDManagementSetting
from .policies.nat import CiscoFTDNATPolicy
from .policies.access_control import CiscoFTDAccessControlDefaultAction, CiscoFTDAccessControlLoggingSetting, CiscoFTDAccessControlPolicy, CiscoFTDAccessPolicyInheritanceSettings, CiscoFTDFilePolicy, CiscoFTDIdentityPolicy, CiscoFTDInspectorConfig, CiscoFTDInspectorOverrideConfig, CiscoFTDNetworkAnalysisPolicy, CiscoFTDPolicyAssignment, CiscoFTDPrefilterDefaultAction, CiscoFTDPrefilterPolicy, CiscoFTDPrefilterRule, CiscoFTDSecurityIntelligencePolicy, CiscoFTDVariableSet
from .objects.selectors import CiscoFTDTimeRange, CiscoFTDURLCategory, CiscoFTDVLANObject
from .network.routing import CiscoFTDECMPZone, CiscoFTDPolicyBasedRoute, CiscoFTDRoute, CiscoFTDSLAMonitor, CiscoFTDVirtualRouter
from .objects.application import CiscoFTDApplication
from .objects.service import CiscoFTDPortObjectGroup, CiscoFTDProtocolPortObject
from .evidence.snapshot import CiscoFTDSnapshotInventory
from .evidence.native import CiscoFTDNativeResource
from .evidence.collection import CiscoFTDCollectionMetadata
from .evidence.device import CiscoFTDArchivedDeviceEvidence, CiscoFTDDeviceIdentityEvidence
from .evidence.links import (
    CiscoFTDManagerLinkEvidence,
    CiscoFTDPolicyMapReferenceCandidate,
    CiscoFTDRevisionLinkEvidence,
)
from .evidence.coverage import (
    CiscoFTDDeploymentAccounting,
    CiscoFTDFieldAccounting,
    CiscoFTDFieldShapes,
    CiscoFTDRecordAccounting,
    CiscoFTDSourceCoverage,
    CiscoFTDSourceCoverageArea,
)


class CiscoFTDConfig(BaseModel):
    source_vendor: str = "cisco_ftd"
    source_product: str = "Cisco Firepower Threat Defense"
    version: Optional[str] = None
    cmi_enabled: Optional[bool] = None
    management_ipv4: Optional[str] = None
    management_netmask: Optional[str] = None
    management_gateway: Optional[str] = None
    management_dns_servers: List[str] = Field(default_factory=list)
    ssh_access_list: List[str] = Field(default_factory=list)
    diagnostic_interface: Optional[str] = None
    interfaces: List[CiscoFTDInterface] = Field(default_factory=list)
    static_routes: List[CiscoFTDStaticRoute] = Field(default_factory=list)
    management_settings: List[CiscoFTDManagementSetting] = Field(default_factory=list)
    input_source_type: str = "ftd-text-evidence"
    source_plane: str = "ftd-cli"
    source_metadata: Dict[str, Any] = Field(default_factory=dict)
    snapshot_inventory: Optional[CiscoFTDSnapshotInventory] = None
    collection_metadata: CiscoFTDCollectionMetadata = Field(default_factory=CiscoFTDCollectionMetadata)
    network_addresses: List[CiscoFTDNetworkAddress] = Field(default_factory=list)
    network_address_overrides: List[CiscoFTDNetworkAddressOverride] = Field(default_factory=list)
    network_groups: List[CiscoFTDNetworkGroup] = Field(default_factory=list)
    protocol_port_objects: List[CiscoFTDProtocolPortObject] = Field(default_factory=list)
    port_object_groups: List[CiscoFTDPortObjectGroup] = Field(default_factory=list)
    applications: List[CiscoFTDApplication] = Field(default_factory=list)
    sla_monitors: List[CiscoFTDSLAMonitor] = Field(default_factory=list)
    virtual_routers: List[CiscoFTDVirtualRouter] = Field(default_factory=list)
    policy_based_routes: List[CiscoFTDPolicyBasedRoute] = Field(default_factory=list)
    ecmp_zones: List[CiscoFTDECMPZone] = Field(default_factory=list)
    certificates: List[CiscoFTDCertificate] = Field(default_factory=list)
    certificate_maps: List[CiscoFTDCertificateMap] = Field(default_factory=list)
    certificate_enrollments: List[CiscoFTDCertificateEnrollment] = Field(default_factory=list)
    address_pools: List[CiscoFTDAddressPool] = Field(default_factory=list)
    group_policies: List[CiscoFTDGroupPolicy] = Field(default_factory=list)
    s2s_ike_settings: List[CiscoFTDS2SIKESettings] = Field(default_factory=list)
    s2s_ipsec_settings: List[CiscoFTDS2SIPsecSettings] = Field(default_factory=list)
    s2s_advanced_settings: List[CiscoFTDS2SAdvancedSettings] = Field(default_factory=list)
    ra_vpn_ipsec_settings: List[CiscoFTDRAVPNIPsecSettings] = Field(default_factory=list)
    ldap_attribute_maps: List[CiscoFTDLDAPAttributeMap] = Field(default_factory=list)
    ra_vpn_load_balance_settings: List[CiscoFTDRAVPNLoadBalanceSettings] = Field(default_factory=list)
    ra_vpn_address_assignment_settings: List[CiscoFTDRAVPNAddressAssignmentSettings] = Field(default_factory=list)
    secure_client_settings: List[CiscoFTDSecureClientSettings] = Field(default_factory=list)
    ra_vpn_ipsec_crypto_maps: List[CiscoFTDRAVPNIPsecCryptoMap] = Field(default_factory=list)
    prefilter_policies: List[CiscoFTDPrefilterPolicy] = Field(default_factory=list)
    prefilter_rules: List[CiscoFTDPrefilterRule] = Field(default_factory=list)
    prefilter_default_actions: List[CiscoFTDPrefilterDefaultAction] = Field(default_factory=list)
    network_analysis_policies: List[CiscoFTDNetworkAnalysisPolicy] = Field(default_factory=list)
    inspector_configs: List[CiscoFTDInspectorConfig] = Field(default_factory=list)
    inspector_override_configs: List[CiscoFTDInspectorOverrideConfig] = Field(default_factory=list)
    variable_sets: List[CiscoFTDVariableSet] = Field(default_factory=list)
    url_categories: List[CiscoFTDURLCategory] = Field(default_factory=list)
    vlan_objects: List[CiscoFTDVLANObject] = Field(default_factory=list)
    security_zones: List[CiscoFTDSecurityZone] = Field(default_factory=list)
    interface_groups: List[CiscoFTDInterfaceGroup] = Field(default_factory=list)
    device_interfaces: List[CiscoFTDDeviceInterface] = Field(default_factory=list)
    source_interfaces: List[CiscoFTDInterfaceSource] = Field(default_factory=list)
    routes: List[CiscoFTDRoute] = Field(default_factory=list)
    access_control_policies: List[CiscoFTDAccessControlPolicy] = Field(default_factory=list)
    access_control_logging_settings: List[CiscoFTDAccessControlLoggingSetting] = Field(default_factory=list)
    security_intelligence_policies: List[CiscoFTDSecurityIntelligencePolicy] = Field(default_factory=list)
    identity_policies: List[CiscoFTDIdentityPolicy] = Field(default_factory=list)
    access_control_default_actions: List[CiscoFTDAccessControlDefaultAction] = Field(default_factory=list)
    access_policy_inheritance_settings: List[CiscoFTDAccessPolicyInheritanceSettings] = Field(default_factory=list)
    policy_assignments: List[CiscoFTDPolicyAssignment] = Field(default_factory=list)
    nat_policies: List[CiscoFTDNATPolicy] = Field(default_factory=list)
    time_ranges: List[CiscoFTDTimeRange] = Field(default_factory=list)
    intrusion_policies: List[CiscoFTDIntrusionPolicy] = Field(default_factory=list)
    intrusion_rule_groups: List[CiscoFTDIntrusionRuleGroup] = Field(default_factory=list)
    intrusion_rule_behaviors: List[CiscoFTDIntrusionRuleBehavior] = Field(default_factory=list)
    intrusion_rule_overrides: List[CiscoFTDIntrusionRuleOverride] = Field(default_factory=list)
    file_policies: List[CiscoFTDFilePolicy] = Field(default_factory=list)
    decryption_policies: List[CiscoFTDDecryptionPolicy] = Field(default_factory=list)
    dns_policies: List[CiscoFTDDNSPolicy] = Field(default_factory=list)
    fmc_user_roles: List[CiscoFTDFMCUserRole] = Field(default_factory=list)
    fmc_users: List[CiscoFTDFMCUser] = Field(default_factory=list)
    dhcp_servers: List[CiscoFTDDHCPServer] = Field(default_factory=list)
    dhcp_relay_settings: List[CiscoFTDDHCPRelaySettings] = Field(default_factory=list)
    realms: List[CiscoFTDRealm] = Field(default_factory=list)
    realm_user_groups: List[CiscoFTDRealmUserGroup] = Field(default_factory=list)
    realm_users: List[CiscoFTDRealmUser] = Field(default_factory=list)
    local_realm_users: List[CiscoFTDLocalRealmUser] = Field(default_factory=list)
    s2s_vpn_topologies: List[CiscoFTDS2SVPNTopology] = Field(default_factory=list)
    s2s_vpn_endpoints: List[CiscoFTDS2SVPNEndpoint] = Field(default_factory=list)
    ike_policies: List[CiscoFTDIKEPolicy] = Field(default_factory=list)
    ipsec_proposals: List[CiscoFTDIPsecProposal] = Field(default_factory=list)
    ra_vpn_policies: List[CiscoFTDRAVPNPolicy] = Field(default_factory=list)
    ra_vpn_connection_profiles: List[CiscoFTDRAVPNConnectionProfile] = Field(default_factory=list)
    native_resources: List[CiscoFTDNativeResource] = Field(default_factory=list)
    unsupported_evidence: List[Dict[str, Any]] = Field(default_factory=list)

    @property
    def archived_device_evidence(self) -> CiscoFTDArchivedDeviceEvidence | None:
        value = self.source_metadata.get("archived_device_evidence")
        if not isinstance(value, (dict, CiscoFTDArchivedDeviceEvidence)):
            return None
        return CiscoFTDArchivedDeviceEvidence.model_validate(value)

    def set_archived_device_evidence(
        self, value: CiscoFTDArchivedDeviceEvidence | dict[str, Any],
    ) -> CiscoFTDArchivedDeviceEvidence:
        evidence = (
            value if isinstance(value, CiscoFTDArchivedDeviceEvidence)
            else CiscoFTDArchivedDeviceEvidence.model_validate(value)
        )
        self.source_metadata["archived_device_evidence"] = evidence.model_dump(
            mode="python", exclude_unset=True,
        )
        return evidence

    @property
    def device_identity_evidence(self) -> CiscoFTDDeviceIdentityEvidence | None:
        value = self.source_metadata.get("device_identity_evidence")
        if not isinstance(value, (dict, CiscoFTDDeviceIdentityEvidence)):
            return None
        return CiscoFTDDeviceIdentityEvidence.model_validate(value)

    def set_device_identity_evidence(
        self, value: CiscoFTDDeviceIdentityEvidence | dict[str, Any],
    ) -> CiscoFTDDeviceIdentityEvidence:
        evidence = (
            value if isinstance(value, CiscoFTDDeviceIdentityEvidence)
            else CiscoFTDDeviceIdentityEvidence.model_validate(value)
        )
        self.source_metadata["device_identity_evidence"] = evidence.model_dump(
            mode="python", exclude_unset=True,
        )
        return evidence

    @property
    def revision_link_evidence(self) -> CiscoFTDRevisionLinkEvidence | None:
        value = self.source_metadata.get("revision_link_evidence")
        if not isinstance(value, (dict, CiscoFTDRevisionLinkEvidence)):
            return None
        return CiscoFTDRevisionLinkEvidence.model_validate(value)

    def set_revision_link_evidence(
        self, value: CiscoFTDRevisionLinkEvidence | dict[str, Any],
    ) -> CiscoFTDRevisionLinkEvidence:
        evidence = value if isinstance(value, CiscoFTDRevisionLinkEvidence) else (
            CiscoFTDRevisionLinkEvidence.model_validate(value)
        )
        self.source_metadata["revision_link_evidence"] = evidence.model_dump(
            mode="python", exclude_unset=True,
        )
        return evidence

    @property
    def manager_link_evidence(self) -> CiscoFTDManagerLinkEvidence | None:
        value = self.source_metadata.get("manager_link_evidence")
        if not isinstance(value, (dict, CiscoFTDManagerLinkEvidence)):
            return None
        return CiscoFTDManagerLinkEvidence.model_validate(value)

    def set_manager_link_evidence(
        self, value: CiscoFTDManagerLinkEvidence | dict[str, Any],
    ) -> CiscoFTDManagerLinkEvidence:
        evidence = value if isinstance(value, CiscoFTDManagerLinkEvidence) else (
            CiscoFTDManagerLinkEvidence.model_validate(value)
        )
        self.source_metadata["manager_link_evidence"] = evidence.model_dump(
            mode="python", exclude_unset=True,
        )
        return evidence

    @property
    def policy_map_reference_candidates(self) -> list[CiscoFTDPolicyMapReferenceCandidate]:
        values = self.source_metadata.get("policy_map_reference_candidates", ())
        if not isinstance(values, list):
            return []
        return [CiscoFTDPolicyMapReferenceCandidate.model_validate(value) for value in values]

    def set_policy_map_reference_candidates(
        self, values: list[CiscoFTDPolicyMapReferenceCandidate | dict[str, Any]],
    ) -> list[CiscoFTDPolicyMapReferenceCandidate]:
        candidates = [
            value if isinstance(value, CiscoFTDPolicyMapReferenceCandidate)
            else CiscoFTDPolicyMapReferenceCandidate.model_validate(value)
            for value in values
        ]
        self.source_metadata["policy_map_reference_candidates"] = [
            candidate.model_dump(mode="python", exclude_unset=True) for candidate in candidates
        ]
        return candidates

    @property
    def source_coverage(self) -> CiscoFTDSourceCoverage:
        value = self.source_metadata.get("coverage")
        if isinstance(value, CiscoFTDSourceCoverage):
            return value
        return CiscoFTDSourceCoverage.model_validate(value if isinstance(value, dict) else {})

    def set_source_coverage(self, value: CiscoFTDSourceCoverage | dict[str, Any]) -> CiscoFTDSourceCoverage:
        coverage = value if isinstance(value, CiscoFTDSourceCoverage) else CiscoFTDSourceCoverage.model_validate(value)
        self.source_metadata["coverage"] = coverage.model_dump(mode="python", exclude_unset=True)
        return coverage

    def set_coverage_area(
        self, area: str, value: CiscoFTDSourceCoverageArea | dict[str, Any],
    ) -> CiscoFTDSourceCoverageArea:
        coverage = self.source_coverage
        current = coverage.root.get(area)
        details = value.model_dump(mode="python", exclude_unset=True) if isinstance(
            value, CiscoFTDSourceCoverageArea,
        ) else value
        merged = {
            **(current.model_dump(mode="python", exclude_unset=True)
               if isinstance(current, CiscoFTDSourceCoverageArea) else {}),
            **details,
        }
        areas = dict(coverage.root)
        areas[area] = CiscoFTDSourceCoverageArea.model_validate(merged)
        self.set_source_coverage(areas)
        return areas[area]

    @property
    def field_accounting(self) -> list[CiscoFTDFieldAccounting]:
        value = self.source_metadata.get("field_accounting", ())
        if not isinstance(value, list):
            return []
        return [row if isinstance(row, CiscoFTDFieldAccounting) else CiscoFTDFieldAccounting.model_validate(row)
                for row in value]

    def set_field_accounting(
        self, values: list[CiscoFTDFieldAccounting | dict[str, Any]],
    ) -> list[CiscoFTDFieldAccounting]:
        rows = [row if isinstance(row, CiscoFTDFieldAccounting) else CiscoFTDFieldAccounting.model_validate(row)
                for row in values]
        self.source_metadata["field_accounting"] = [
            row.model_dump(mode="python", exclude_unset=True) for row in rows
        ]
        return rows

    @property
    def field_shapes(self) -> CiscoFTDFieldShapes:
        value = self.source_metadata.get("field_shapes", {})
        if isinstance(value, CiscoFTDFieldShapes):
            return value
        return CiscoFTDFieldShapes.model_validate(value if isinstance(value, dict) else {})

    def set_field_shapes(self, value: CiscoFTDFieldShapes | dict[str, Any]) -> CiscoFTDFieldShapes:
        shapes = value if isinstance(value, CiscoFTDFieldShapes) else CiscoFTDFieldShapes.model_validate(value)
        self.source_metadata["field_shapes"] = shapes.model_dump(mode="python")
        return shapes

    @property
    def record_accounting(self) -> CiscoFTDRecordAccounting:
        value = self.source_metadata.get("record_accounting", {})
        if isinstance(value, CiscoFTDRecordAccounting):
            return value
        return CiscoFTDRecordAccounting.model_validate(value if isinstance(value, dict) else {})

    def set_record_accounting(self, value: CiscoFTDRecordAccounting | dict[str, Any]) -> CiscoFTDRecordAccounting:
        accounting = value if isinstance(value, CiscoFTDRecordAccounting) else CiscoFTDRecordAccounting.model_validate(value)
        self.source_metadata["record_accounting"] = accounting.model_dump(mode="python", exclude_unset=True)
        return accounting

    @property
    def deployment_accounting(self) -> CiscoFTDDeploymentAccounting:
        value = self.source_metadata.get("deployment_accounting", {})
        if isinstance(value, CiscoFTDDeploymentAccounting):
            return value
        return CiscoFTDDeploymentAccounting.model_validate(value if isinstance(value, dict) else {})

    def set_deployment_accounting(
        self, value: CiscoFTDDeploymentAccounting | dict[str, Any],
    ) -> CiscoFTDDeploymentAccounting:
        accounting = value if isinstance(value, CiscoFTDDeploymentAccounting) else (
            CiscoFTDDeploymentAccounting.model_validate(value)
        )
        self.source_metadata["deployment_accounting"] = accounting.model_dump(mode="python", exclude_unset=True)
        return accounting
