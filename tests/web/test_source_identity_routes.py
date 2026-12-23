import io
import json

from pathlib import Path

import pytest
from openpyxl import load_workbook

from fwmigrate.web import create_app
from tests.web.source_reporting_fixtures import _test_cert_pem

@pytest.mark.parametrize("vendor", ["fortigate", "palo_alto"])
def test_address_workspace_nested_references_and_exports(vendor):
    source = """config firewall address
    edit host
        set subnet 192.0.2.1 255.255.255.255
    next
    edit other
        set subnet 192.0.2.2 255.255.255.255
    next
end
config firewall addrgrp
    edit inner
        set member host
    next
    edit outer
        set member inner
    next
end
config firewall policy
    edit 1
        set name rule
        set srcaddr outer
        set dstaddr all
    next
end
config firewall central-snat-map
    edit 2
        set orig-addr host
        set dst-addr host
    next
end
""" if vendor == "fortigate" else """<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
<address><entry name="host"><ip-netmask>192.0.2.1</ip-netmask></entry>
<entry name="other"><ip-netmask>192.0.2.2</ip-netmask></entry></address>
<address-group><entry name="inner"><static><member>host</member></static></entry>
<entry name="outer"><static><member>inner</member></static></entry></address-group>
<rulebase><security><rules><entry name="rule"><source><member>outer</member></source>
<destination><member>any</member></destination></entry></rules></security>
<nat><rules><entry name="translation"><source><member>host</member></source>
<destination><member>host</member></destination></entry></rules></nat></rulebase>
</entry></vsys></entry></devices></config>"""
    client = create_app({"TESTING": True}).test_client()
    base = {"source_vendor": vendor, "source": {"vendor": vendor, "source_text": source}}

    def query(**options):
        response = client.post("/api/source-objects/analysis", json={**base, "analysis_type": "usage", **options})
        assert response.status_code == 200, response.data[:200]
        return response

    page = query(limit=1).get_json()
    assert page["summary"] == {"referenced": 1, "no_references_found": 1}, page
    host = page["results"][0]
    assert host["direct_count"] == 2 and host["direct_reference_occurrences"] == 3
    assert host["indirect_count"] == 2
    detail = query(focus=host["object_id"]).get_json()["results"][0]
    assert {e["source_section"] for e in detail["indirect"]} == {"address_groups", "policies"}
    assert query(offset=1).get_json()["results"][0]["name"] == "other"
    preview = client.post("/api/preview", data={"source_vendor": vendor, "file": (
        io.BytesIO(source.encode()), "test.conf" if vendor == "fortigate" else "test.xml")}).get_json()
    original = next(r for r in preview["sections"]["addresses"] if r["name"] == "host")
    for key in ("object_id", "address_kind", "normalized_value", "scope_id"):
        assert original[key] == host[key]
    for edge in detail["direct"] + detail["indirect"]:
        assert edge["source_object_id"] in {r["object_id"] for r in preview["sections"][edge["source_section"]]}
    assert page["source_digest"] == preview["source_digest"]
    changed = query(source={"vendor": vendor, "source_text": source.replace("192.0.2.1", "198.51.100.7")}).get_json()
    assert changed["source_digest"] != page["source_digest"]
    assert "198.51.100.7" in changed["results"][0]["normalized_value"]
    assert query(limit=1).get_json() == page
    for mode in ("duplicates", "overlaps", "usage"):
        csv = query(analysis_type=mode, export="csv").data
        assert b"Analysis coverage" in csv
        workbook = load_workbook(io.BytesIO(query(analysis_type=mode, export="xlsx").data), read_only=True)
        assert workbook.sheetnames == [mode.title(), "Analysis Coverage"]
        if mode == "usage":
            assert len(list(workbook.active.values)) == 3
        workbook.close()

def test_fortigate_identity_projection_certificates_and_references():
    from pathlib import Path

    base_conf = Path("tests/fixtures/fortigate/identity_authentication_full.conf").read_text(encoding="utf-8")
    valid_pem = _test_cert_pem(cn="valid.example", days_before=-10, days_after=90)
    expiring_pem = _test_cert_pem(cn="expiring.example", days_before=-10, days_after=10)
    expired_pem = _test_cert_pem(cn="expired.example", days_before=-40, days_after=-5)
    future_pem = _test_cert_pem(cn="future.example", days_before=10, days_after=90)
    source = (
        "#config-version=FG200F-7.4.6-FW-build2726-241205:opmode=0:vdom=0:user=admin\n"
        + base_conf
        + f"""
config user local
    edit "ldap_user"
        set type ldap
        set ldap-server "ldap"
        set two-factor fortitoken
        set fortitoken "FTK2111111111111"
        set passwd ENC SECRET_PASSWD_VALUE
    next
    edit "broken_ldap"
        set status disable
        set type ldap
        set ldap-server "missing_ldap"
        set two-factor disable
    next
end
config user fortitoken
    edit "FTK2111111111111"
        set status active
    next
end
config system accprofile
    edit "NetAdmin"
        set netgrp read-write
        set fwgrp read-write
        set sysgrp read
    next
end
config system admin
    edit "netadmin"
        set accprofile "NetAdmin"
        set remote-auth enable
        set remote-group "users"
        set trusthost1 192.168.10.0 255.255.255.0
        set password ENC ADMIN_SECRET_VALUE
    next
    edit "openadmin"
        set accprofile "super_admin"
        set trusthost1 0.0.0.0 0.0.0.0
    next
end
config firewall policy
    edit 1
        set name "allow_users"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set groups "users"
    next
end
config vpn certificate local
    edit "ValidCert"
        set certificate "{valid_pem.strip()}"
        set private-key "-----BEGIN RSA PRIVATE KEY-----\nNEVER_EXPOSE_KEY\n-----END RSA PRIVATE KEY-----"
    next
    edit "ExpiringCert"
        set certificate "{expiring_pem.strip()}"
    next
    edit "ExpiredCert"
        set certificate "{expired_pem.strip()}"
    next
    edit "FutureCert"
        set certificate "{future_pem.strip()}"
    next
    edit "MissingCert"
    next
end
"""
    )
    client = create_app({"TESTING": True}).test_client()
    base = {"source_vendor": "fortigate", "source": {"vendor": "fortigate", "source_text": source}}
    preview = client.post(
        "/api/preview",
        data={"source_vendor": "fortigate", "defer_details": "true", "file": (io.BytesIO(source.encode()), "fg.conf")},
    ).get_json()
    assert preview["success"] is True, preview
    assert "certificates" in preview["deferred_sections"]

    users = {row["name"]: row for row in preview["sections"]["local_users"]}
    assert users["ldap_user"]["authentication_summary"] == "LDAP · ldap"
    assert users["ldap_user"]["account_status"] == "Enabled"
    assert "7.4.6" in users["ldap_user"]["account_status_evidence"]
    assert users["ldap_user"]["mfa_summary"] == "FortiToken"
    assert users["broken_ldap"]["authentication_summary"] == "LDAP · Unresolved"
    assert users["broken_ldap"]["account_status"] == "Disabled"
    assert users["broken_ldap"]["mfa_summary"] == "Disabled"

    admins = {row["name"]: row for row in preview["sections"]["administrators"]}
    assert admins["netadmin"]["access_profile"] == "NetAdmin"
    assert admins["netadmin"]["access_profile_status"] == "Resolved"
    assert admins["netadmin"]["authentication_summary"] == "LDAP · ldap"
    assert admins["netadmin"]["trusted_hosts_summary"] == "Restricted"
    assert admins["netadmin"]["configured_trusted_hosts"] == ["192.168.10.0/24"]
    assert any(p["area"] == "Network" and p["configured_access"] == "Read / Write" for p in admins["netadmin"]["configured_permissions"])
    assert admins["openadmin"]["trusted_hosts_summary"] == "Unrestricted"

    # Secrets must never appear anywhere in preview JSON
    preview_text = str(preview)
    assert "SECRET_PASSWD_VALUE" not in preview_text
    assert "ADMIN_SECRET_VALUE" not in preview_text
    assert "NEVER_EXPOSE_KEY" not in preview_text

    # Deferred certificates section loads with X.509 metadata and validity statuses
    certs_resp = client.post(
        "/api/preview/section",
        json={**base, "section": "certificates"},
    )
    assert certs_resp.status_code == 200
    certs = {row["name"]: row for row in certs_resp.get_json()["rows"]}
    assert certs["ValidCert"]["certificate_status"] == "Within Validity Period"
    assert certs["ValidCert"]["common_name"] == "valid.example"
    assert certs["ValidCert"]["sha256_fingerprint"]
    assert certs["ExpiringCert"]["certificate_status"] == "Expiring Soon"
    assert certs["ExpiredCert"]["certificate_status"] == "Expired"
    assert certs["FutureCert"]["certificate_status"] == "Not Yet Valid"
    assert certs["MissingCert"]["certificate_status"] == "Unverified"
    assert "NEVER_EXPOSE_KEY" not in str(certs_resp.get_json())

    # On-demand identity references resolution
    group = next(row for row in preview["sections"]["user_groups"] if row["name"] == "users")
    assert group["identity_reference_count"] >= 2
    refs_resp = client.post(
        "/api/preview/section",
        json={
            **base,
            "section": "user_groups",
            "identity_object_id": group["object_id"],
        },
    )
    assert refs_resp.status_code == 200
    refs = refs_resp.get_json()
    assert any(dep["configured_name"] == "local" and dep["resolution_status"] == "Resolved" for dep in refs["dependencies"])
    assert any(con["section"] == "policies" for con in refs["consumers"])


def test_palo_alto_identity_projection_and_references():
    valid_pem = _test_cert_pem(cn="pan.example", days_before=-5, days_after=60)
    source = f"""<config>
  <shared>
    <certificate>
      <entry name="PanCert">
        <public-key>{valid_pem}</public-key>
        <private-key>PAN_PRIVATE_KEY_SECRET</private-key>
      </entry>
      <entry name="NoKeyCert" />
    </certificate>
    <server-profile>
      <ldap><entry name="Corp-LDAP"><server><entry name="dc1"><address>10.1.1.10</address></entry></server><bind-password>LDAP_BIND_SECRET</bind-password></entry></ldap>
      <mfa><entry name="Okta-MFA"><mfa-vendor-type>okta</mfa-vendor-type></entry></mfa>
    </server-profile>
    <authentication-profile>
      <entry name="Corp-Auth">
        <method><ldap><server-profile>Corp-LDAP</server-profile></ldap></method>
        <multi-factor-auth><mfa-enable>yes</mfa-enable><mfa-server-profile>Okta-MFA</mfa-server-profile></multi-factor-auth>
      </entry>
    </authentication-profile>
  </shared>
  <devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
    <local-user-database>
      <user><entry name="pan_user"><phash>PAN_PHASH_SECRET</phash><disabled>no</disabled></entry></user>
    </local-user-database>
  </entry></vsys></entry></devices>
  <mgt-config>
    <users>
      <entry name="secadmin">
        <authentication-profile>Corp-Auth</authentication-profile>
        <role-type>custom</role-type>
        <custom-admin-role>CustomSecRole</custom-admin-role>
      </entry>
    </users>
    <admin-role>
      <entry name="CustomSecRole">
        <role><device><webui><network>enable</network></webui></device></role>
      </entry>
    </admin-role>
  </mgt-config>
</config>"""
    client = create_app({"TESTING": True}).test_client()
    base = {"source_vendor": "palo_alto", "source": {"vendor": "palo_alto", "source_text": source}}
    preview = client.post(
        "/api/preview",
        data={"source_vendor": "palo_alto", "defer_details": "true", "file": (io.BytesIO(source.encode()), "pan.xml")},
    ).get_json()
    assert preview["success"] is True, preview

    users = {row["name"]: row for row in preview["sections"]["local_users"]}
    assert users["pan_user"]["authentication_summary"] == "Local Password"
    assert users["pan_user"]["account_status"] == "Enabled"

    profiles = {row["name"]: row for row in preview["sections"]["authentication_profiles"]}
    assert profiles["Corp-Auth"]["authentication_summary"] == "LDAP · Corp-LDAP"
    assert profiles["Corp-Auth"]["mfa_summary"] == "External"

    admins = {row["name"]: row for row in preview["sections"]["administrators"]}
    assert admins["secadmin"]["access_profile"] == "CustomSecRole"
    assert admins["secadmin"]["authentication_summary"] == "LDAP · Corp-LDAP"
    assert admins["secadmin"]["mfa_summary"] == "External"

    preview_text = str(preview)
    assert "PAN_PRIVATE_KEY_SECRET" not in preview_text
    assert "PAN_PHASH_SECRET" not in preview_text
    assert "LDAP_BIND_SECRET" not in preview_text

    certs_resp = client.post(
        "/api/preview/section",
        json={**base, "section": "certificates"},
    )
    certs = {row["name"]: row for row in certs_resp.get_json()["rows"]}
    assert certs["PanCert"]["certificate_status"] == "Within Validity Period"
    assert certs["PanCert"]["certificate_type"] == "Local"
    assert certs["NoKeyCert"]["certificate_status"] == "Unverified"
    assert "PAN_PRIVATE_KEY_SECRET" not in str(certs_resp.get_json())

    auth_prof = profiles["Corp-Auth"]
    refs_resp = client.post(
        "/api/preview/section",
        json={
            **base,
            "section": "authentication_profiles",
            "identity_object_id": auth_prof["object_id"],
        },
    )
    refs = refs_resp.get_json()
    assert any(dep["configured_name"] == "Corp-LDAP" and dep["resolution_status"] == "Resolved" for dep in refs["dependencies"])
    assert any(dep["configured_name"] == "Okta-MFA" and dep["resolution_status"] == "Resolved" for dep in refs["dependencies"])
    assert any(con["configured_name"] == "secadmin" for con in refs["consumers"])
