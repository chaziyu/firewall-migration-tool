"""Flask API tests for Phase 3 Traffic Simulators & Structural Config Diff."""

from __future__ import annotations

import io
import json

from fwmigrate.web import create_app

_FG_CONF = """#config-version=FGT60F-7.4.9-FW-build2829-250101:opmode=0:vdom=0:user=admin
config system interface
    edit "internal"
        set vdom "root"
        set ip 10.10.0.1 255.255.255.0
    next
    edit "wan1"
        set vdom "root"
        set ip 198.51.100.2 255.255.255.248
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 198.51.100.1
        set device "wan1"
    next
end
config firewall policy
    edit 1
        set name "Allow_HTTPS"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
        set nat enable
    next
end
"""

_FG_CONF_2 = _FG_CONF.replace('set name "Allow_HTTPS"', 'set name "Allow_HTTPS_V2"')

_JUNIPER_ROUTES = """set routing-options static route 0.0.0.0/0 next-hop 192.0.2.1
set routing-options static route 10.20.0.0/16 next-hop 192.0.2.2
set routing-options static route 10.20.1.0/24 next-hop 192.0.2.3
deactivate routing-options static route 10.20.1.0/24
set routing-options static route 2001:db8:20::/48 next-hop 2001:db8::1
"""

_PA_XML = """<config version="11.1.0">
  <devices><entry name="fw">
    <network>
      <interface><ethernet>
        <entry name="ethernet1/1"><link-state>up</link-state><layer3><ip><entry name="198.51.100.2/29"/></ip></layer3></entry>
        <entry name="ethernet1/2"><link-state>up</link-state><layer3><ip><entry name="10.10.0.1/24"/></ip></layer3></entry>
      </ethernet></interface>
      <virtual-router><entry name="default">
        <interface><member>ethernet1/1</member><member>ethernet1/2</member></interface>
        <routing-table><ip><static-route>
          <entry name="def"><destination>0.0.0.0/0</destination><interface>ethernet1/1</interface><nexthop><ip-address>198.51.100.1</ip-address></nexthop></entry>
        </static-route></ip></routing-table>
      </entry></virtual-router>
    </network>
    <vsys><entry name="vsys1">
      <zone>
        <entry name="untrust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
        <entry name="trust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
      </zone>
      <rulebase><security><rules>
        <entry name="Allow_HTTPS">
          <from><member>trust</member></from><to><member>untrust</member></to>
          <source><member>any</member></source><destination><member>any</member></destination>
          <service><member>service-https</member></service><action>allow</action>
        </entry>
      </rules></security></rulebase>
    </entry></vsys>
  </entry></devices>
</config>"""


def test_simulator_endpoints_fortigate_and_paloalto():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    fg_src = {"vendor": "fortigate", "source_text": _FG_CONF, "source_name": "fg1.conf"}
    pa_src = {"vendor": "palo_alto", "source_text": _PA_XML, "source_name": "pa1.xml"}

    # Policy lookup
    r = client.post("/api/source/policy-lookup", json={
        "source_vendor": "fortigate",
        "source": fg_src,
        "src_iface": "internal",
        "dst_iface": "wan1",
        "src_addr": "10.10.0.10",
        "dst_addr": "8.8.8.8",
        "protocol": "tcp/443",
    })
    assert r.status_code == 200
    assert r.get_json()["matched"] is True

    r_pa = client.post("/api/source/policy-lookup", json={
        "source_vendor": "palo_alto",
        "source": pa_src,
        "src_zone": "trust",
        "dst_zone": "untrust",
        "src_addr": "10.10.0.10",
        "dst_addr": "8.8.8.8",
        "protocol": "tcp",
        "dst_port": "443",
    })
    assert r_pa.status_code == 200
    assert r_pa.get_json()["matched"] is True

    # Route lookup
    rt = client.post("/api/source/route-lookup", json={
        "source_vendor": "fortigate",
        "source": fg_src,
        "dest_ip": "8.8.8.8",
    })
    assert rt.status_code == 200
    assert rt.get_json()["winner"]["interface"] == "wan1"

    rt_bad = client.post("/api/source/route-lookup", json={
        "source_vendor": "palo_alto",
        "source": pa_src,
        "dest_ip": "bad-ip",
    })
    assert rt_bad.status_code == 200
    assert rt_bad.get_json()["valid"] is False

    # Packet trace
    tr = client.post("/api/source/packet-trace", json={
        "source_vendor": "palo_alto",
        "source": pa_src,
        "src_ip": "10.10.0.10",
        "dst_ip": "8.8.8.8",
        "dst_port": "443",
        "protocol": "tcp",
    })
    assert tr.status_code == 200
    assert tr.get_json()["verdict"] == "ALLOW"

    # Config diff (multipart upload)
    diff_resp = client.post(
        "/api/source/config-diff",
        data={
            "source_vendor": "fortigate",
            "source": json.dumps(fg_src),
            "compare_file": (io.BytesIO(_FG_CONF_2.encode("utf-8")), "fg2.conf"),
        },
        content_type="multipart/form-data",
    )
    assert diff_resp.status_code == 200
    diff_data = diff_resp.get_json()
    assert diff_data["has_diff"] is True
    assert diff_data["summary"]["modified"] == 1

    # Cross-vendor mismatch rejected with 400
    cross = client.post(
        "/api/source/config-diff",
        data={
            "source_vendor": "fortigate",
            "source": json.dumps(fg_src),
            "compare_file": (io.BytesIO(_PA_XML.encode("utf-8")), "pa.xml"),
        },
        content_type="multipart/form-data",
    )
    assert cross.status_code == 400

    # Unsupported vendor rejected with 400
    bad_vendor = client.post("/api/source/policy-lookup", json={
        "source_vendor": "checkpoint",
        "source": {"vendor": "checkpoint", "source_text": ""},
    })
    assert bad_vendor.status_code == 400


def test_juniper_route_lookup_reports_configured_candidates_without_forwarding_winner():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    response = client.post("/api/source/route-lookup", json={
        "source_vendor": "juniper_srx",
        "source": {"vendor": "juniper_srx", "source_text": _JUNIPER_ROUTES},
        "dest_ip": "10.20.1.8",
    })

    assert response.status_code == 200
    data = response.get_json()
    assert data["vendor"] == "juniper_srx"
    assert data["selection_status"] == "CONFIGURED_CANDIDATES_ONLY"
    assert data["winner"] is None
    assert [candidate["destination"] for candidate in data["candidates"]] == [
        "10.20.1.0/24",
        "10.20.0.0/16",
        "0.0.0.0/0",
    ]
    assert data["candidates"][0]["effective_state"] == "INACTIVE"
    assert "not operational forwarding entries" in data["warning"]

    ipv6 = client.post("/api/source/route-lookup", json={
        "source_vendor": "juniper_srx",
        "source": {"vendor": "juniper_srx", "source_text": _JUNIPER_ROUTES},
        "dest_ip": "2001:db8:20::5",
    })
    assert ipv6.status_code == 200
    assert [row["destination"] for row in ipv6.get_json()["candidates"]] == ["2001:db8:20::/48"]

    invalid = client.post("/api/source/route-lookup", json={
        "source_vendor": "juniper_srx",
        "source": {"vendor": "juniper_srx", "source_text": _JUNIPER_ROUTES},
        "dest_ip": "not-an-ip",
    })
    assert invalid.status_code == 200
    assert invalid.get_json()["valid"] is False


def test_juniper_config_diff_compares_typed_source_model():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    current = {"vendor": "juniper_srx", "source_text": _JUNIPER_ROUTES, "source_name": "before.set"}
    changed = _JUNIPER_ROUTES.replace("192.0.2.2", "192.0.2.99")
    response = client.post(
        "/api/source/config-diff",
        data={
            "source_vendor": "juniper_srx",
            "source": json.dumps(current),
            "compare_file": (io.BytesIO(changed.encode("utf-8")), "after.set"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["vendor"] == "juniper_srx"
    assert data["has_diff"] is True
    assert data["summary"]["modified"] > 0
    assert data["mode"] == "typed_effective_and_source_statements"
    assert "Unmodeled source statements" in data["warning"]


def test_juniper_config_diff_does_not_return_secret_values():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    source_text = 'set security ike policy ike1 pre-shared-key ascii-text "JUNIPER_TEST_PSK"\n'
    current = {"vendor": "juniper_srx", "source_text": source_text, "source_name": "before.set"}
    response = client.post(
        "/api/source/config-diff",
        data={
            "source_vendor": "juniper_srx",
            "source": json.dumps(current),
            "compare_file": (io.BytesIO(source_text.encode("utf-8")), "after.set"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert "JUNIPER_TEST_PSK" not in response.get_data(as_text=True)


def test_config_diff_large_multipart_source_and_source_digest_cache():
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    pad_addrs = "\n".join(
        f'    edit "addr_{i}"\n        set subnet 10.{(i >> 8) & 255}.{i & 255}.0 255.255.255.0\n    next'
        for i in range(8500)
    )
    large_conf = f"{_FG_CONF}\nconfig firewall address\n{pad_addrs}\nend\n"
    assert len(large_conf.encode("utf-8")) > 550_000

    # 1. Multipart >500 KB source field succeeds (previously 413)
    fg_src = {"vendor": "fortigate", "source_text": large_conf, "source_name": "large.conf"}
    diff_resp = client.post(
        "/api/source/config-diff",
        data={
            "source_vendor": "fortigate",
            "source": json.dumps(fg_src),
            "compare_file": (io.BytesIO(large_conf.encode("utf-8")), "large_2.conf"),
        },
        content_type="multipart/form-data",
    )
    assert diff_resp.status_code == 200
    assert diff_resp.get_json()["has_diff"] is False

    # 2. Preview populates analysis_cache + sealed_source_store, enabling source_digest calls
    prev = client.post(
        "/api/preview",
        data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(large_conf.encode("utf-8")), "large.conf"),
        },
        content_type="multipart/form-data",
    )
    assert prev.status_code == 200
    digest = prev.get_json()["source_digest"]

    for ep, extra in (
        ("/api/source/audit", {}),
        ("/api/source/where-used", {"query": "10.0.1.0/24"}),
        ("/api/source/route-lookup", {"dest_ip": "8.8.8.8"}),
        ("/api/extract/excel", {"excel_profile": "fast"}),
    ):
        resp = client.post(ep, json={"source_vendor": "fortigate", "source_digest": digest, **extra})
        assert resp.status_code == 200

    diff_digest = client.post(
        "/api/source/config-diff",
        data={
            "source_vendor": "fortigate",
            "source_digest": digest,
            "compare_file": (io.BytesIO(large_conf.encode("utf-8")), "large_2.conf"),
        },
        content_type="multipart/form-data",
    )
    assert diff_digest.status_code == 200

    # 3. Unknown digest returns 410 source_expired
    expired = client.post("/api/source/audit", json={
        "source_vendor": "fortigate",
        "source_digest": "0" * 64,
    })
    assert expired.status_code == 410
    assert expired.get_json()["error_code"] == "source_expired"

def test_juniper_route_lookup_includes_connected_and_qualified_candidates():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    source = """set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24
set routing-instances blue instance-type virtual-router
set routing-instances blue interface ge-0/0/0.0
set routing-instances blue routing-options static route 192.0.2.0/24 qualified-next-hop 198.51.100.1 preference 15
"""
    response = client.post("/api/source/route-lookup", json={
        "source_vendor": "juniper_srx", "source": {"vendor": "juniper_srx", "source_text": source},
        "dest_ip": "192.0.2.10", "routing_instance": "blue",
    })
    assert response.status_code == 200
    result = response.get_json()
    assert result["winner"] is None
    assert all(row["routing_instance"] == "blue" for row in result["candidates"])
    assert any(row["type"] == "Configured connected network" and row["interface"] == "ge-0/0/0.0" for row in result["candidates"])
    assert any(row["next_hop_state"] == "Qualified next hop" and row["preference"] == 15 for row in result["candidates"])
