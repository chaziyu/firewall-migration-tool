import io
import json
import zipfile

from openpyxl import load_workbook

from fwmigrate.web import create_app


DOMAIN_ID = "e276abec-e0f2-11e3-8169-6d9ed49b625f"

ASA_SAMPLE = """\
hostname asa-web-01
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.0.1 255.255.255.0
!
object network WEB_SRV
 host 10.10.0.50
 nat (inside,outside) static 198.51.100.50
!
object service APP_8443
 service tcp destination eq 8443
!
access-list OUTSIDE_IN extended permit object APP_8443 any object WEB_SRV
access-group OUTSIDE_IN in interface outside
!
route outside 0.0.0.0 0.0.0.0 198.51.100.1 1
"""


def test_web_cisco_asa_to_cisco_ftd_review_approve_build_and_download():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    source = {
        "source_text": ASA_SAMPLE,
        "source_name": "asa-web-01.cfg",
        "vendor": "cisco_asa",
    }
    options = {
        "manager_target": "192.0.2.10",
        "domain_id": DOMAIN_ID,
        "domain_name": "Global",
        "policy_name": "WEB_ACP",
        "nat_policy_name": "WEB_NAT",
        "target_mode": "new",
    }

    req_resp = client.post("/api/migration/cisco_asa_to_cisco_ftd/requirements", json={"source": source, "options": options})
    assert req_resp.status_code == 200
    req_data = req_resp.get_json()
    assert req_data["success"] is True
    assert req_data["source_scopes"] == ["single"]

    prep_resp = client.post("/api/migration/cisco_asa_to_cisco_ftd/design/prepare", json={"source": source, "options": options})
    assert prep_resp.status_code == 200
    prep_data = prep_resp.get_json()
    selected = [
        row["key"]
        for row in prep_data["report"]["items"]
        if row["render_disposition"] in {"CREATE", "REUSE"} and not row["blockers"]
    ]
    assert selected

    app_resp = client.post(
        "/api/migration/cisco_asa_to_cisco_ftd/design/approve",
        json={"source": source, "options": options, "draft": prep_data["draft"], "selected_items": selected},
    )
    assert app_resp.status_code == 200
    approval = app_resp.get_json()["approval"]

    build_resp = client.post(
        "/api/migration/cisco_asa_to_cisco_ftd/build",
        json={"source": source, "options": options, "approval": approval},
    )
    assert build_resp.status_code == 200
    artifact = build_resp.get_json()["artifact"]
    assert artifact["deployment_available"] is False

    preview_resp = client.post(
        "/api/migration/cisco_asa_to_cisco_ftd/artifact-preview",
        json={"source": source, "artifact": artifact},
    )
    assert preview_resp.status_code == 200
    files = preview_resp.get_json()["files"]
    assert set(files) == {
        "cisco_fmc_operations.json",
        "cisco_fmc_bindings.json",
        "cisco_fmc_curl.sh",
        "ftd_application_instructions.txt",
    }

    ops_resp = client.post(
        "/api/migration/cisco_asa_to_cisco_ftd/fmc-operations",
        json={"source": source, "artifact": artifact},
    )
    assert ops_resp.status_code == 200
    assert json.loads(ops_resp.data)["operation_count"] >= 6

    bundle_resp = client.post(
        "/api/migration/cisco_asa_to_cisco_ftd/bundle",
        json={"source": source, "artifact": artifact},
    )
    assert bundle_resp.status_code == 200
    with zipfile.ZipFile(io.BytesIO(bundle_resp.data)) as archive:
        names = set(archive.namelist())
        assert {
            "cisco_fmc_operations.json",
            "cisco_fmc_bindings.json",
            "cisco_fmc_curl.sh",
            "ftd_application_instructions.txt",
            "source_inventory.xlsx",
        } <= names
        wb = load_workbook(io.BytesIO(archive.read("source_inventory.xlsx")), read_only=True)
        assert wb.sheetnames

    # Tampered artifact is rejected
    tampered = dict(artifact)
    tampered["file_sha256"] = {"cisco_fmc_operations.json": "0" * 64}
    bad_resp = client.post(
        "/api/migration/cisco_asa_to_cisco_ftd/bundle",
        json={"source": source, "artifact": tampered},
    )
    assert bad_resp.status_code == 400
