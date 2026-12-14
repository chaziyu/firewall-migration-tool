import json

from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source


def test_references_detect_cycles_ambiguous_wrong_kind_unresolved_and_out_of_scope():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "objects": {
            "networkaddresses": [
                {"id": "n-dup-1", "name": "DupName", "type": "Host", "value": "10.0.0.1"},
                {"id": "n-dup-2", "name": "DupName", "type": "Host", "value": "10.0.0.2"},
                {
                    "id": "n-other-dom",
                    "name": "OtherDomNet",
                    "type": "Host",
                    "value": "10.9.9.9",
                    "metadata": {"domain": {"id": "dom-2", "name": "Other"}},
                },
            ],
            "networkgroups": [
                {"id": "g-1", "name": "G1", "objects": [{"id": "g-2", "name": "G2", "type": "NetworkGroup"}]},
                {"id": "g-2", "name": "G2", "objects": [{"id": "g-1", "name": "G1", "type": "NetworkGroup"}]},
            ],
            "protocolportobjects": [
                {"id": "svc-1", "name": "HTTPS", "protocol": "TCP", "port": "443"},
            ],
        },
        "access_policies": [
            {
                "id": "acp-1",
                "name": "ACP-1",
                "rules": [
                    {
                        "id": "r-1",
                        "name": "Ref-Tests",
                        "action": "ALLOW",
                        "sourceNetworks": {"objects": [{"name": "DupName"}]},
                        "destinationNetworks": {
                            "objects": [
                                {"id": "svc-1", "name": "HTTPS"},  # wrong kind
                                {"id": "missing-uuid", "name": "Missing"},  # unresolved
                            ]
                        },
                    }
                ],
            }
        ],
        "collection": {"status": "SUCCESS", "parts": []},
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    statuses = {(issue.field, issue.status) for issue in result.derived.unresolved_references}
    assert ("source_networks", "AMBIGUOUS") in statuses
    assert ("destination_networks", "WRONG_KIND") in statuses
    assert ("destination_networks", "UNRESOLVED") in statuses
    assert ("members", "UNVERIFIED") in statuses
