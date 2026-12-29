from types import SimpleNamespace as Record

from fwmigrate.vendors.cisco_ftd.derived.route_evidence import build_route_evidence


def test_route_destination_candidates_preserve_scope_and_ambiguity():
    def native(uid):
        return Record(source_plane="fmc-backup-vms", source_id=uid,
                      destination=Record(value="192.0.2.0/24"), gateway=None,
                      interface=Record(name="inside"))

    lina = Record(destination="192.0.2.0", mask="255.255.255.0", gateway="198.51.100.1",
                  interface="inside", source_attributes={"source_plane": "fmc-backup-lina",
                                                         "source_line_number": 10})
    config = Record(source_plane="fmc-backup", routes=[native("v1")], static_routes=[lina])
    evidence = build_route_evidence(config)
    assert evidence["vms"]["v1"]["status"] == "UNIQUE_DESTINATION_CANDIDATE"
    assert evidence["lina"][10]["gateway_comparison"] == "UNVERIFIED"
    assert evidence["lina"][10]["interface_comparison"] == "EQUAL"
    assert not evidence["lina"][10]["scope_verified"]
    config.routes.append(native("v2"))
    evidence = build_route_evidence(config)
    assert evidence["lina"][10]["status"] == "AMBIGUOUS_DESTINATION"
    assert "vms_id" not in evidence["lina"][10]
