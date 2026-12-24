from fwmigrate.analysis.objects.semantics import AddressKind, DefinitionStatus, ValueOrigin
from fwmigrate.vendors.fortigate.address_semantics import classify_address as classify_fortigate
from fwmigrate.vendors.fortigate.model.address import FGAddress
from fwmigrate.vendors.palo_alto.address_semantics import classify_address as classify_panos
from fwmigrate.vendors.palo_alto.model.address import PANAddress


def test_fortigate_default_is_versioned_and_source_type_stays_absent():
    item = FGAddress(name="host", subnet="192.0.2.10 255.255.255.255")

    unknown_version = classify_fortigate(item)
    assert unknown_version.address_kind is AddressKind.IP_HOST
    assert unknown_version.type_origin is ValueOrigin.INFERRED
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
    for version in ("6.4.10", "7.2.0", "7.4.10", "7.6.1", "7.6.6"):
        for name in ("all", "FIREWALL_AUTH_PORTAL_ADDRESS", "FABRIC_DEVICE", "Wildcard_isakmp_4500"):
            item = FGAddress(name=name, raw_extra={"uuid": "test"})
            before = item.model_dump()
            result = classify_fortigate(item, fortios_version=version)
            assert result.address_kind is AddressKind.IP_SUBNET
            assert result.normalized_value == "0.0.0.0/0"
            assert result.source_value is None
            assert result.type_origin is ValueOrigin.VENDOR_DEFAULT
            assert f"FG-{version}-ADDRESS-SUBNET-DEFAULT" in result.evidence_ids
            assert item.model_dump() == before


def test_fortigate_missing_version_or_conflicting_selector_never_assumes_any():
    for item, version in (
        (FGAddress(name="unknown"), None),
        (FGAddress(name="unknown"), "99.1.1"),
        (FGAddress(name="fqdn", fqdn="example.test"), "7.6.1"),
        (FGAddress(name="future", raw_extra={"future-selector": "x"}), "7.6.1"),
        (FGAddress(name="invalid", type="ipmask", subnet="bad"), "7.6.1"),
        (FGAddress(name="reported", type="ipmask", explicit_fields={"subnet"}), "7.6.1"),
    ):
        assert classify_fortigate(item, fortios_version=version).normalized_value != "0.0.0.0/0"
