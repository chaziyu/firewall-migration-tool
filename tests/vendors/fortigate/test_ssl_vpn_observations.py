from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.vpn.ssl_vpn import FGSSLVPNPortal, FGSSLVPNSettings
from fwmigrate.vendors.fortigate.transform.vpn.ssl_vpn import transform_ssl_vpn
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def test_minimal_settings_do_not_imply_active_ssl_vpn():
    config = FortiGateConfig(
        vpn={
            "ssl_vpn_settings": [FGSSLVPNSettings(vdom="root", port=443, servercert="Fortinet_Factory")],
            "ssl_vpn_portals": [FGSSLVPNPortal(name="full-access", vdom="root", tunnel_mode="enable", ip_pools=["pool"])],
        },
        objects={
            "addresses": [
                FGAddress(name="pool", vdom="root", type="iprange", start_ip="192.0.2.200", end_ip="192.0.2.210"),
                FGAddress(name="pool", vdom="other", type="iprange", start_ip="198.51.100.1", end_ip="198.51.100.2"),
            ],
        },
    )
    before = config.model_dump()
    settings, portals = transform_ssl_vpn(config, "7.2.11")
    assert settings[0]["configuration_readiness"] == "Configuration requires review"
    assert settings[0]["reported_listener_port"] == 443
    assert settings[0]["direct_ssl_policy_count"] == 0
    assert settings[0]["portal_count"] == 1
    assert settings[0]["portal_summary"][0]["name"] == "full-access"
    assert portals[0]["resolved_ip_pools"] == ["pool: 192.0.2.200–192.0.2.210 (11 addresses)"]
    assert portals[0]["split_tunneling_effective"] == "enable (FortiOS 7.2.11 default)"
    assert config.model_dump() == before


def test_unknown_defaults_and_ambiguous_pool_are_not_guessed():
    config = FortiGateConfig(
        vpn={
            "ssl_vpn_settings": [FGSSLVPNSettings(vdom="root", status="disable")],
            "ssl_vpn_portals": [FGSSLVPNPortal(name="p", vdom="root", tunnel_mode="enable", ip_pools=["pool"])],
        },
        objects={"addresses": [FGAddress(name="pool"), FGAddress(name="pool")]},
    )
    settings, portals = transform_ssl_vpn(config, "7.4.13")
    assert settings[0]["configuration_readiness"] == "Explicitly disabled"
    assert portals[0]["resolved_ip_pools"] == ["pool: Ambiguous"]
    assert portals[0]["split_tunneling_effective"] == "Not specified"


def test_unknown_ssl_scope_does_not_fall_back_to_root():
    config = FortiGateConfig(
        vpn={
            "ssl_vpn_settings": [FGSSLVPNSettings(vdom=None, source_interface=["wan1"], default_portal="p")],
            "ssl_vpn_portals": [FGSSLVPNPortal(name="p", vdom="root", tunnel_mode="enable")],
        },
        network={"interfaces": [{"name": "wan1", "vdom": "root"}]},
        firewall={"firewall_policies": [{"policy_id": 1, "vdom": "root", "srcintf": ["ssl.root"], "action": "accept"}]},
    )
    settings, _ = transform_ssl_vpn(config)
    assert "Listening interface wan1: unresolved or ambiguous" in settings[0]["configuration_observations"]
    assert "Default portal unresolved or ambiguous" in settings[0]["configuration_observations"]
    assert settings[0]["direct_ssl_policy_count"] == 0


def test_ssl_observations_are_built_once_per_analysis(monkeypatch):
    from fwmigrate.vendors.fortigate.transform import transformer

    original = transformer.transform_ssl_vpn
    calls = []
    def counted(config, version=None):
        calls.append(version)
        return original(config, version)

    monkeypatch.setattr(transformer, "transform_ssl_vpn", counted)
    analysis = FortiGateSourceReporter().analyze_source("config vpn ssl settings\n    set status disable\nend\n")
    first = analysis.derived.ssl_vpn_observations
    analysis.report_context
    FortiGateSourceReporter().build_preview(analysis)
    assert analysis.derived.ssl_vpn_observations is first
    assert len(calls) == 1
