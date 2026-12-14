import json

from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source


def test_service_objects_ports_icmp_and_nested_groups():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "objects": {
            "protocolportobjects": [
                {
                    "id": "svc-https",
                    "name": "HTTPS",
                    "protocol": "TCP",
                    "port": "443",
                    "isSystemDefined": True,
                },
                {
                    "id": "svc-range",
                    "name": "High-Ports",
                    "protocol": "TCP",
                    "port": "8000",
                    "endPort": "8080",
                },
            ],
            "icmpv4objects": [
                {
                    "id": "svc-icmp",
                    "name": "Echo-Request",
                    "protocol": "ICMP",
                    "icmpType": 8,
                    "icmpCode": 0,
                }
            ],
            "portobjectgroups": [
                {
                    "id": "pg-web",
                    "name": "Web-Services",
                    "objects": [
                        {"id": "svc-https", "name": "HTTPS", "type": "ProtocolPortObject"},
                        {"id": "pg-inner", "name": "Inner-Group", "type": "PortObjectGroup"},
                    ],
                },
                {
                    "id": "pg-inner",
                    "name": "Inner-Group",
                    "objects": [{"id": "svc-range", "name": "High-Ports", "type": "ProtocolPortObject"}],
                },
            ],
        },
        "collection": {"status": "SUCCESS", "parts": []},
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    svcs = {s.source_id: s for s in result.config.protocol_port_objects}
    assert set(svcs) == {"svc-https", "svc-range", "svc-icmp"}
    assert svcs["svc-https"].is_system_defined is True
    assert svcs["svc-range"].port == "8000"
    assert svcs["svc-range"].end_port == "8080"
    assert svcs["svc-icmp"].icmp_type == 8
    assert svcs["svc-icmp"].icmp_code == 0

    groups = {g.source_id: g for g in result.config.port_object_groups}
    assert len(groups["pg-web"].members) == 2
    assert groups["pg-web"].members[1].source_id == "pg-inner"
