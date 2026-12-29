"""Regression checks for scoped backup policy and logging evidence."""

import io
import json

import pytest

from fwmigrate.collection.checkpoint import backup_sql
from fwmigrate.collection.checkpoint.backup_mgmt import build_management_responses
from fwmigrate.collection.checkpoint.backup_policy_evidence import compact_geo_settings

DOMAIN = "41e821a0-3720-11e3-aa6e-0800200c9fde"
OTHER = "51e821a0-3720-11e3-aa6e-0800200c9fde"


def uid(n):
    return f"10000000-0000-0000-0000-{n:012d}"


def test_geo_settings_exclude_metadata_and_unrecognized_values():
    payload = json.dumps(["source.GeoSettings", {
        "otherscountriesblock": False, "enforcedReservedAddr": True,
        "defaultCountriesDirection": "both", "othersCountriesBlockAlert": "bad text",
        "countriesRulesList": None, "logSuppressionSize": 12, "secret": "never export",
    }])
    assert compact_geo_settings(payload) == {
        "othersCountriesBlock": False, "enforcedReservedAddr": True,
        "defaultCountriesDirection": "both", "country_rules_present": False, "logSuppressionSize": 12,
    }
    assert compact_geo_settings("not json") is None


@pytest.mark.parametrize("native", [False, True])
def test_copy_policy_evidence_is_scoped_and_bounded(monkeypatch, native):
    if not native:
        monkeypatch.setattr(backup_sql, "NATIVE", None)
    revision = f"{DOMAIN}\t0\t1\t10\tf"
    columns = "domainid, dlesession, fromversion, toversion, deleted"
    geo = json.dumps(["source.GeoSettings", {"othersCountriesBlock": True, "secret": "private"}])
    blocks = [
        "COPY domainversion (domainid, currentversion) FROM stdin;\n" + f"{DOMAIN}\t5\n",
        f"COPY accessctrlrule_data (objid, {columns}) FROM stdin;\n",
        f"COPY dleobjectderef_data (objid, {columns}) FROM stdin;\n",
        f"COPY geoprotectionprofile_data (objid, blockbycountriessettings, {columns}) FROM stdin;\n"
        + f"{uid(1)}\t{geo}\t{revision}\n",
        f"COPY simplifiedthreatpolicy_data (objid, threatpreventionmainprofile, {columns}) FROM stdin;\n"
        + f"{uid(2)}\t{uid(3)}\t{revision}\n",
        f"COPY threatpreventionprofile_data (objid, name, {columns}) FROM stdin;\n"
        + f"{uid(3)}\tProfile\t{revision}\n",
        f"COPY multiplekeyexchanges_data (objid, cryptographyhash, {columns}) FROM stdin;\n"
        + f"{uid(4)}\t2\t{revision}\n",
        f"COPY ct_multiple_key_exchanges_ake1_methods_data (owner_id, ake1methods, {columns}) FROM stdin;\n"
        + f"{uid(4)}\t{uid(5)}\t{revision}\n"
        + f"{uid(4)}\t{uid(6)}\t{OTHER}\t0\t1\t10\tf\n",
        f"COPY cpnetworkobject_data (objid, ipaddress4, forwardlogs, logkeepdaysvalue, {columns}) FROM stdin;\n"
        + f"{uid(7)}\t192.0.2.1\tt\t30\t{revision}\n",
    ]
    summary, _ = backup_sql.read_management_bundle(io.BytesIO("".join(b + "\\.\n" for b in blocks).encode()))
    records = {r["source_table"]: r for r in summary if r.get("type") == "backup-candidate-security-record"}
    assert records["geoprotectionprofile_data"]["source_fields"]["blockbycountriessettings"] == {
        "othersCountriesBlock": True,
    }
    assert records["simplifiedthreatpolicy_data"]["reference_candidates"]["threatpreventionmainprofile"][0]["name"] == "Profile"
    assert records["multiplekeyexchanges_data"]["source_fields"]["ake1methods"] == [uid(5)]
    assert records["cpnetworkobject_data"]["source_fields"]["ipaddress4"] == "192.0.2.1"
    assert "private" not in str(summary)


def test_implied_rule_fields_and_inline_links_preserve_placement_scope():
    def row(n, **fields):
        return {"domainid": DOMAIN, "objid": uid(n), **fields}

    active = {
        "policypackage_data": [row(10, accesspolicycontainer=uid(11))],
        "accesspolicycontainer_data": [row(11, accesspolicy=uid(12))],
        "accesspolicy_data": [row(12)],
        "ct_policy_with_layers_layers_data": [{"domainid": DOMAIN, "owner_id": uid(12), "layers": uid(3), "layer_order": "0"}],
        "impliedrulebase_data": [row(1)],
        "impliedrule_data": [row(2, enablecaptiveportal="f", frequencyunit="60", matchcriteria="all")],
        "accessctrlrulebase_data": [row(3), row(4)],
        "accessctrlrule_data": [row(5, inlinelayer=uid(4))],
        "accessinlinerulebaseentity_data": [
            row(6, grandrulebaseowner=uid(3), inlinelayerrulebase=uid(4)),
            {"domainid": OTHER, "objid": uid(7), "grandrulebaseowner": uid(3), "inlinelayerrulebase": uid(4)},
        ],
        "rulebaseentitylocalinstance_data": [
            row(8, owner=uid(1), entity=uid(2), entitytype="RULE"),
            row(9, owner=uid(3), entity=uid(5), entitytype="RULE"),
        ],
    }
    responses = build_management_responses(active)
    implied = next(r for r in responses if r["command"] == "backup/implied-rulebase")["data"]["rulebase"][0]
    assert implied["backup-captive-portal-enabled"] is False
    assert implied["backup-source-fields"] == {"frequencyunit": "60", "matchcriteria": "all"}
    access = next(r for r in responses if r["command"] == "show-access-rulebase")["data"]["rulebase"][0]
    assert access["backup-inline-placement-evidence"]["link_uids"] == [uid(6)]


def test_vpn_exchange_link_requires_explicit_unbroken_scoped_link():
    def row(n, **fields):
        return {"domainid": DOMAIN, "objid": uid(n), **fields}

    active = {
        "dleobjectderef_data": [
            row(1, name="Community", cpmitype="intranet_community", cpmitable="communities"),
            row(2, name="Exchange", cpmitable="skip_this_reference_validation"),
        ],
        "multiplekeyexchanges_data": [row(2)],
        "linkschema": [row(3, sourcefieldspath="cryptography")],
        "link_data": [
            {"domainid": DOMAIN, "sourceobjectid": uid(1), "destinationobjectid": uid(2),
             "linkschemaid": uid(3), "broken": "f"},
            {"domainid": DOMAIN, "sourceobjectid": uid(1), "destinationobjectid": uid(2),
             "linkschemaid": uid(3), "broken": "t"},
            {"domainid": OTHER, "sourceobjectid": uid(1), "destinationobjectid": uid(2),
             "linkschemaid": uid(3), "broken": "f"},
        ],
    }
    community = next(r for r in build_management_responses(active) if r["command"] == "show-vpn-communities")
    links = community["data"]["objects"][0]["backup-key-exchange-links"]
    assert len(links) == 1
    assert links[0]["uid"] == uid(2)
    assert links[0]["schema_field_path"] == "cryptography"


def test_parser_topic_reference_does_not_join_unrelated_timeout_settings():
    revision = f"{DOMAIN}\t0\t1\t10\tf"
    columns = "domainid, dlesession, fromversion, toversion, deleted"
    dump = (
        "COPY domainversion (domainid, currentversion) FROM stdin;\n"
        f"{DOMAIN}\t5\n\\.\n"
        f"COPY accessctrlrule_data (objid, {columns}) FROM stdin;\n\\.\n"
        f"COPY fwparsertopic_data (objid, aggrtcptimeout, aggrtcptimeoutenable, {columns}) FROM stdin;\n"
        f"{uid(1)}\t60\tt\t{revision}\n\\.\n"
        f"COPY dleobjectderef_data (objid, cpmitable, cpmitype, {columns}) FROM stdin;\n"
        f"{uid(1)}\tsd_topics\tsd_topic_per_profile\t{revision}\n\\.\n"
        f"COPY fwparseractivationpertopic_data (objid, parsertopic, {columns}) FROM stdin;\n"
        f"{uid(2)}\t{uid(1)}\t{revision}\n\\.\n"
    ).encode()
    summary, _ = backup_sql.read_management_bundle(io.BytesIO(dump))
    record = next(r for r in summary if r.get("source_table") == "fwparseractivationpertopic_data")
    assert record["source_fields"]["parser_topic_candidate"]["source_table"] == "sd_topics"
    assert "parser_topic_settings" not in record["source_fields"]
