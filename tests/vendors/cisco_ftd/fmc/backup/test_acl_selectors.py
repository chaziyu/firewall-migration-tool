from types import SimpleNamespace as Record

from fwmigrate.vendors.cisco_ftd.derived.acl_selectors import attach_acl_selector_evidence
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import _selector_states


def test_selector_presence_is_not_any():
    states = _selector_states({"sourceNetworks": None, "destNetworks": [],
                               "sourcePorts": {"objects": []}, "services": ""})
    assert states["sourceNetworks"] == "NULL"
    assert states["destNetworks"] == "EMPTY"
    assert states["sourcePorts"] == "EMPTY"
    assert states["sourceZones"] == "ABSENT"


def test_vms_selector_candidates_require_unique_id_and_revision():
    context = "archive:1/revision:2"
    rule = Record(source_plane="fmc-backup", source_context=context, source_attributes={"native_rule_id": 7},
                  raw_extra={"backup_selector_states": {"sourceNetworks": "NULL"}})
    def native(ctx=context + "/vms"):
        return Record(source_plane="fmc-backup-vms", source_context=ctx, source_id="7",
                      source_attributes={"resource_type": "VMSAccessControlRule", "native_type": "UnifiedNGFWRule"},
                      raw_extra={"native_bindings": {"condition/sources": {"entries": [{"status": "RESOLVED"}]}}})

    config = Record(source_metadata={"archive_id": "1", "revision": "2"},
                    native_resources=[native(), native("archive:1/revision:3/vms")],
                    access_control_policies=[Record(rules=[rule])])
    evidence = {7: {"owner_kind": "acp"}}
    attach_acl_selector_evidence(config, evidence)
    selectors = evidence[7]["vms_selector_evidence"]
    assert selectors["status"] == "ID_CANDIDATE"
    assert selectors["fields"]["sourceNetworks"]["deployment_state"] == "NULL"
    assert selectors["fields"]["sourceNetworks"]["vms_state"] == "OBSERVED"
    assert selectors["fields"]["sourcePorts"]["vms_state"] == "NOT_OBSERVED"
    assert not selectors["effective_conditions_verified"]
    config.native_resources.append(native())
    attach_acl_selector_evidence(config, evidence)
    assert evidence[7]["vms_selector_evidence"] == {"status": "AMBIGUOUS"}
    assert "vms_selector_evidence" not in rule.raw_extra
