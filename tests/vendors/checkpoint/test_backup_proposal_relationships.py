"""Source-scoped proposal and topic evidence from synthetic backup records."""

import json

from fwmigrate.collection.checkpoint.backup_mgmt import build_management_responses
from fwmigrate.collection.checkpoint.backup_policy_evidence import (
    compact_geo_settings,
    parser_topic_candidate,
    parser_topic_data_domain_evidence,
    parser_topic_index,
)
from fwmigrate.vendors.checkpoint.extraction.common import build_typed_object
from fwmigrate.vendors.checkpoint.model.vpn import CPVPNCommunity
from fwmigrate.vendors.checkpoint.models import CheckPointResponse

LOCAL = "41e821a0-3720-11e3-aa6e-0800200c9fde"
SHARED = "a0bbbc99-adef-4ef8-bb6d-defdefdefdef"
OTHER = "51e821a0-3720-11e3-aa6e-0800200c9fde"


def uid(n):
    return f"10000000-0000-0000-0000-{n:012d}"


def test_community_proposals_resolve_only_unique_visible_exchanges():
    fw = (f":ike_p1 ( :ike_p1_use_multiple_key_exchanges (true) "
          f":ike_p1_multiple_key_exchanges (ReferenceObject :Uid ({uid(2)})) ) "
          f":ike_p2 ( :ike_p2_use_multiple_key_exchanges (false) "
          f":ike_p2_pfs_multiple_key_exchanges (ReferenceObject :Uid ({uid(3)})) )")
    active = {
        "dleobjectderef_data": [
            {"domainid": LOCAL, "objid": uid(1), "name": "Community", "cpmitype": "intranet_community",
             "cpmitable": "communities", "fwset": fw},
        ],
        "multiplekeyexchanges_data": [
            {"domainid": SHARED, "objid": uid(2)},
            {"domainid": OTHER, "objid": uid(3)},
        ],
        "ct_multiple_key_exchanges_ake1_methods_data": [
            {"domainid": SHARED, "owner_id": uid(2), "ake1methods": uid(4)},
            {"domainid": OTHER, "owner_id": uid(2), "ake1methods": uid(5)},
        ],
    }
    community = next(r for r in build_management_responses(active) if r["command"] == "show-vpn-communities")
    evidence = community["data"]["objects"][0]["backup-ike-proposal-evidence"]
    assert evidence["ike_p1"]["use_multiple"] is True
    assert evidence["ike_p1"]["exchange_candidate"]["domain_uid"] == SHARED
    assert [r["source_uid"] for r in evidence["ike_p1"]["exchange_candidate"]["methods"]["ake1methods"]] == [uid(4)]
    assert evidence["ike_p2"]["use_multiple"] is False
    assert evidence["ike_p2"]["reference_uid"] == uid(3)
    assert "exchange_candidate" not in evidence["ike_p2"]
    typed = build_typed_object(CheckPointResponse(command="show-vpn-communities"),
                               community["data"]["objects"][0], CPVPNCommunity)
    assert typed.raw_extra["backup-ike-proposal-evidence"]["ike_p1"]["use_multiple"] is True


def test_geo_candidates_keep_only_explicit_supported_fields():
    value = json.dumps(["source.GeoSettings", {"countriesRulesList": [
        ["source.Rule", {"country": "GB", "direction": "From Country", "action": "Drop",
                         "track": "Log", "secret": "excluded"}],
        {"country": {"Uid": uid(1)}, "action": "9"},
        {"country": "unrecognized", "action": "Accept"},
    ]}])
    result = compact_geo_settings(value)
    assert result["country_rule_candidates"] == [
        {"country": "GB", "direction": "From Country", "action": "Drop", "track": "Log"},
        {"country_uid": uid(1)},
    ]
    assert result["country_rules_unparsed"] is True
    assert "excluded" not in str(result)


def test_topic_resolution_rejects_ambiguous_and_foreign_domains():
    rows = [
        {"domainid": SHARED, "objid": uid(1), "cpmitable": "sd_topics"},
        {"domainid": OTHER, "objid": uid(2), "cpmitable": "sd_topics"},
        {"domainid": SHARED, "objid": uid(3), "cpmitable": "sd_topics"},
        {"domainid": SHARED, "objid": uid(4), "checkpointobjid": uid(3), "cpmitable": "sd_topics"},
        {"domainid": SHARED, "objid": uid(5), "cpmitable": "communities"},
    ]
    index = parser_topic_index(rows)
    assert parser_topic_candidate(index, uid(1), LOCAL, {SHARED})["domain_uid"] == SHARED
    for number in (2, 3, 5):
        assert parser_topic_candidate(index, uid(number), LOCAL, {SHARED}) is None
    assert parser_topic_data_domain_evidence(index, uid(2), LOCAL, {OTHER})["semantics"] == "cross-domain-match-unverified"
    assert parser_topic_data_domain_evidence(index, uid(2), LOCAL, set()) is None
    assert parser_topic_data_domain_evidence(index, uid(3), LOCAL, {SHARED}) is None
