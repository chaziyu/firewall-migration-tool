from io import BytesIO
import json
from types import SimpleNamespace

from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_crypto import add_lina_crypto
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_system import add_system_evidence
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDConfig
from fwmigrate.vendors.cisco_ftd.derived.reconciliation import archived_vpn_rows
from fwmigrate.vendors.cisco_ftd.web_report.shared import _typed_rows


def test_lina_crypto_projects_explicit_clauses_without_secrets():
    text = """crypto ikev2 policy 10
 encryption aes-256
 integrity sha512
 group 14 19
 prf sha512
 lifetime seconds 86400
 pre-shared-key secret
crypto ipsec ikev2 ipsec-proposal Example
 protocol esp encryption aes-256
 protocol esp integrity sha-1
crypto ca certificate chain Example
 certificate secret
"""
    config = CiscoFTDConfig(source_plane="fmc-backup")
    assert add_lina_crypto(config, text, "archive/member") == 2
    ike, = config.ike_policies
    proposal, = config.ipsec_proposals
    assert ike.priority == 10 and ike.lifetime_in_seconds == 86400
    assert ike.encryption_algorithms == ["aes-256"]
    assert ike.diffie_hellman_groups == [14, 19]
    assert ike.prf_integrity_algorithms == ["sha512"]
    assert proposal.encryption_algorithms == ["aes-256"]
    assert proposal.integrity_algorithms == ["sha-1"]
    assert ike.raw_extra["unrecognized_clause_count"] == 1
    assert "secret" not in json.dumps([ike.raw_extra, proposal.raw_extra])
    row, = _typed_rows(config, "ike_policies")
    assert row["details"]["priority"] == 10
    output = BytesIO()
    export_ftd_excel(SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                                     validation=SimpleNamespace(issues=[])), output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        rows = list(book["VPN Source Evidence"].iter_rows(values_only=True))
        assert any("ike_policies" in row for row in rows)
        assert any("ipsec_proposals" in row for row in rows)
    finally:
        book.close()


def test_lina_crypto_conflicts_and_unknown_tokens_remain_unverified():
    config = CiscoFTDConfig(source_plane="fmc-backup")
    add_lina_crypto(config, """crypto ikev2 policy 1
 encryption aes-256
 encryption aes-192
 integrity invalid-secret
!
 group 14
""", "member")
    ike, = config.ike_policies
    assert ike.encryption_algorithms is None
    assert ike.integrity_algorithms is None
    assert ike.diffie_hellman_groups is None
    assert ike.raw_extra["conflicting_fields"] == ["encryption_algorithms"]
    assert ike.raw_extra["unrecognized_clause_count"] == 1


def test_crypto_map_proposals_are_scoped_candidates_in_source_order():
    config = CiscoFTDConfig(source_plane="fmc-backup")
    config.source_metadata["coverage"] = {}
    text = """crypto ipsec ikev2 ipsec-proposal First
 protocol esp encryption aes-256
crypto ipsec ikev2 ipsec-proposal Duplicate
 protocol esp integrity sha-1
crypto ipsec ikev2 ipsec-proposal Duplicate
 protocol esp integrity sha-256
crypto map Example 10 set ikev2 ipsec-proposal First Duplicate Missing
"""
    add_system_evidence(config, text, "member")
    add_lina_crypto(config, text, "member")
    row = next(row for row in archived_vpn_rows(config) if row.get("field") == "set ikev2 ipsec-proposal")
    refs = row["proposal_references"]
    assert [ref["status"] for ref in refs] == ["UNVERIFIED_CANDIDATE", "AMBIGUOUS", "UNRESOLVED"]
    assert [ref["candidate_count"] for ref in refs] == [1, 2, 0]
    config.ipsec_proposals[0].source_context = "different-member"
    row = next(row for row in archived_vpn_rows(config) if row.get("field") == "set ikev2 ipsec-proposal")
    assert row["proposal_references"][0]["status"] == "UNRESOLVED"
