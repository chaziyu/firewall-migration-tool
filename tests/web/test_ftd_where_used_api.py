import json

from fwmigrate.web import create_app


def test_ftd_bundle_quick_search_uses_shared_endpoint():
    source = json.dumps({
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "d1", "name": "Global"},
        "objects": {"hosts": [{"id": "h1", "name": "host-1", "value": "192.0.2.1"}]},
        "access_policies": [],
        "nat_policies": [],
    })
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    request = {"source_vendor": "cisco_ftd", "source": {
        "vendor": "cisco_ftd", "source_text": source, "source_name": "synthetic.json",
    }, "query": "192.0.2.1"}
    first = client.post("/api/source/where-used", json=request)
    second = client.post("/api/source/where-used", json=request)
    assert first.status_code == second.status_code == 200
    assert first.get_json() == second.get_json()
    assert [row["name"] for row in first.get_json()["categories"][0]["rows"]] == ["host-1"]
