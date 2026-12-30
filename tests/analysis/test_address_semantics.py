from fwmigrate.analysis.objects.semantics import AddressKind, DefinitionStatus, ResolutionStatus, ValueOrigin
from fwmigrate.vendors.fortigate.address_semantics import classify_address as classify_fortigate
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
from fwmigrate.vendors.palo_alto.transform.objects.address import classify_address as classify_panos
from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress


def test_fortigate_default_type_does_not_require_exact_version_and_source_type_stays_absent():
    item = FGAddress(name="host", subnet="192.0.2.10 255.255.255.255")

    unknown_version = classify_fortigate(item)
    assert unknown_version.address_kind is AddressKind.IP_HOST
    assert unknown_version.type_origin is ValueOrigin.VENDOR_DEFAULT
    assert unknown_version.evidence_ids == ("FG-IPV4-ADDRESS-TYPE-DEFAULT",)
    assert unknown_version.effective_vendor_type == "ipmask"

    verified_default = classify_fortigate(item, fortios_version="7.6.1")
    assert item.type is None
    assert verified_default.effective_vendor_type == "ipmask"
    assert verified_default.type_origin is ValueOrigin.VENDOR_DEFAULT
    assert verified_default.evidence_ids == ("FG-7.6.1-ADDRESS-TYPE-DEFAULT",)


def test_fortigate_preserves_invalid_range_kind_and_separates_wildcards():
    invalid = classify_fortigate(FGAddress(name="bad-range", type="iprange", start_ip="192.0.2.20", end_ip="192.0.2.1"))
    assert invalid.address_kind is AddressKind.IP_RANGE
    assert invalid.definition_status is DefinitionStatus.INVALID

    wildcard_ip = classify_fortigate(FGAddress(name="mask", type="wildcard", wildcard="192.0.2.1 0.0.0.255"))
    wildcard_dns = classify_fortigate(FGAddress(name="dns", type="fqdn", fqdn="*.example.test"))
    assert wildcard_ip.address_kind is AddressKind.IP_WILDCARD
    assert wildcard_dns.address_kind is AddressKind.WILDCARD_FQDN


def test_fortigate_subnet_validation_and_ambiguous_omitted_type():
    non_contiguous = classify_fortigate(FGAddress(name="bad-mask", type="ipmask", subnet="192.0.2.1 255.0.255.0"))
    assert non_contiguous.address_kind is AddressKind.IP_HOST
    assert non_contiguous.definition_status is DefinitionStatus.INVALID

    ambiguous = classify_fortigate(FGAddress(name="both", subnet="192.0.2.1/32", fqdn="host.example.test"))
    assert ambiguous.address_kind is AddressKind.UNKNOWN
    assert ambiguous.definition_status is DefinitionStatus.AMBIGUOUS


def test_panos_maps_native_type_names_and_detects_conflicts():
    item = PANAddress(name="host", source_path="/shared/address/entry", ip_netmask="192.0.2.10/32")
    result = classify_panos(item)
    assert result.address_kind is AddressKind.IP_HOST
    assert result.effective_vendor_type == "ip-netmask"
    assert result.normalized_value == "192.0.2.10/32"

    conflict = classify_panos(PANAddress(name="bad", source_path="/shared/address/entry",
                                          ip_netmask="192.0.2.0/24", fqdn="host.example.test"))
    assert conflict.address_kind is AddressKind.UNKNOWN
    assert conflict.definition_status is DefinitionStatus.AMBIGUOUS


def test_panos_invalid_ranges_and_wildcards_remain_distinct():
    invalid = classify_panos(PANAddress(name="bad-range", source_path="/shared/address/entry",
                                        ip_range="192.0.2.20-192.0.2.1"))
    wildcard = classify_panos(PANAddress(name="mask", source_path="/shared/address/entry",
                                          ip_wildcard="10.5.1.1/0.127.248.2"))
    assert invalid.address_kind is AddressKind.IP_RANGE
    assert invalid.definition_status is DefinitionStatus.INVALID
    assert wildcard.address_kind is AddressKind.IP_WILDCARD
    assert wildcard.definition_status is DefinitionStatus.UNVERIFIED


def test_fortigate_omitted_ipv4_subnet_uses_documented_default_without_mutation():
    cited = ("6.4.10", "7.2.0", "7.4.10", "7.6.1", "7.6.6")
    for version in (*cited, None, "7.0.15", "7.4.11", "7.6.12"):
        for name in ("all", "FIREWALL_AUTH_PORTAL_ADDRESS", "FABRIC_DEVICE", "Wildcard_isakmp_4500"):
            item = FGAddress(name=name, raw_extra={"uuid": "test"})
            before = item.model_dump()
            result = classify_fortigate(item, fortios_version=version)
            assert result.address_kind is AddressKind.IP_SUBNET
            assert result.normalized_value == "0.0.0.0/0"
            assert result.source_value is None
            assert result.type_origin is ValueOrigin.VENDOR_DEFAULT
            expected = f"FG-{version}-ADDRESS-SUBNET-DEFAULT" if version in cited else "FG-IPV4-ADDRESS-SUBNET-DEFAULT"
            assert expected in result.evidence_ids
            assert result.resolution_status is (
                ResolutionStatus.RUNTIME_DEPENDENT if name in {"FIREWALL_AUTH_PORTAL_ADDRESS", "FABRIC_DEVICE"}
                else ResolutionStatus.NOT_APPLICABLE
            )
            assert item.model_dump() == before


def test_fortigate_conflicting_or_explicitly_invalid_selector_never_assumes_any():
    for item, version in (
        (FGAddress(name="explicit-missing-type", explicit_fields={"type"}), None),
        (FGAddress(name="future", raw_extra={"future-selector": "x"}), None),
        (FGAddress(name="dynamic", sub_type="ems-tag"), None),
        (FGAddress(name="conflict", subnet="192.0.2.1/32", fqdn="host.example.test"), None),
        (FGAddress(name="reported", type="ipmask", explicit_fields={"subnet"}), None),
        (FGAddress(name="v6", address_family="ipv6"), None),
        (FGAddress(name="fqdn", fqdn="example.test"), "7.6.1"),
        (FGAddress(name="future", raw_extra={"future-selector": "x"}), "7.6.1"),
        (FGAddress(name="invalid", type="ipmask", subnet="bad"), "7.6.1"),
        (FGAddress(name="reported", type="ipmask", explicit_fields={"subnet"}), "7.6.1"),
    ):
        assert classify_fortigate(item, fortios_version=version).normalized_value != "0.0.0.0/0"


def test_fortigate_default_display_value_is_shared_and_preserves_source():
    from fwmigrate.vendors.fortigate.reporting.objects import address_report_records

    items = [FGAddress(name="FIREWALL_AUTH_PORTAL_ADDRESS", raw_extra={"uuid": "test"}),
             FGAddress(name="explicit-type", type="ipmask"),
             FGAddress(name="future", raw_extra={"future-selector": "x"})]
    rows = list(address_report_records(items))
    for item, value, metadata in rows[:2]:
        assert value == "0.0.0.0/0"
        assert metadata["normalized_value"] == value
        assert metadata["source_value"] is None
        assert item.subnet is None
    assert rows[0][2]["source_type"] is None
    assert rows[0][2]["resolution_status"] == "runtime_dependent"
    assert rows[1][2]["source_type"] == "ipmask"
    assert rows[2][1] is None
    assert rows[2][2]["address_kind"] == "unknown"
