from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


def test_vpn_xml_reaches_typed_gateways_profiles_and_tunnels():
    config = build_panos_config("""<config><shared><network>
      <ike><gateway><entry name='gw1'><local-interface>ethernet1/1</local-interface><peer-address>198.51.100.1</peer-address><ike-version>ikev2</ike-version></entry></gateway>
        <crypto-profiles><ike-crypto-profiles><entry name='ike-strong'><encryption><member>aes-256-cbc</member></encryption></entry></ike-crypto-profiles><ipsec-crypto-profiles><entry name='ipsec-strong'><protocol>esp</protocol></entry></ipsec-crypto-profiles></crypto-profiles>
      </ike>
      <ipsec>
        <entry name='vpn-main'><tunnel-interface>tunnel.1</tunnel-interface><ipsec-crypto-profile>ipsec-strong</ipsec-crypto-profile><auto-key><ike-gateway><member>gw1</member></ike-gateway></auto-key></entry>
      </ipsec>
    </network></shared></config>""")

    gateway = config.vpn.ike_gateways[0]
    ike_profile = config.vpn.ike_crypto_profiles[0]
    ipsec_profile = config.vpn.ipsec_crypto_profiles[0]
    tunnel = config.vpn.ipsec_tunnels[0]
    assert gateway.name == "gw1"
    assert gateway.peer_address == "198.51.100.1"
    assert ike_profile.name == "ike-strong"
    assert ike_profile.encryption_algorithms == ["aes-256-cbc"]
    assert "encryption_algorithms" in ike_profile.explicit_fields
    assert ipsec_profile.name == "ipsec-strong"
    assert ipsec_profile.protocol == "esp"
    assert tunnel.name == "vpn-main"
    assert tunnel.tunnel_interface == "tunnel.1"
    assert tunnel.ike_gateways == ["gw1"]


def test_disabled_ipsec_interface_reference_is_warning_for_exact_scoped_owner():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><devices>
      <entry name='fw-a'><vsys><entry name='vsys1'><network><ipsec>
        <entry name='shared-name'><disabled>yes</disabled><tunnel-interface>missing-a</tunnel-interface></entry>
      </ipsec></network></entry></vsys></entry>
      <entry name='fw-b'><vsys><entry name='vsys1'><network><ipsec>
        <entry name='shared-name'><disabled>no</disabled><tunnel-interface>missing-b</tunnel-interface></entry>
        <entry name='omitted'><tunnel-interface>missing-c</tunnel-interface></entry>
      </ipsec></network></entry></vsys></entry>
    </devices></config>""")
    issues = [issue for issue in analysis.validation.issues if issue.domain == "reference" and issue.field == "tunnel_interface"]
    severities = {issue.source_name: issue.severity for issue in issues}

    assert [item.disabled for item in analysis.config.vpn.ipsec_tunnels] == ["yes", "no", None]
    assert severities == {"shared-name": "error", "omitted": "error"}
    assert next(issue for issue in issues if issue.source_scope.device_name == "fw-a").severity == "warning"
    assert next(issue for issue in issues if issue.source_scope.device_name == "fw-b" and issue.source_name == "shared-name").severity == "error"


def test_ike_crypto_hash_alias_keeps_authentication_compatibility_and_conflicts():
    source = """<config><shared><network><ike><crypto-profiles><ike-crypto-profiles>
      <entry name='hash-only'><hash><member>sha256</member><member>sha384</member></hash></entry>
      <entry name='authentication-only'><authentication><member>sha1</member></authentication></entry>
      <entry name='empty'><authentication/></entry>
      <entry name='conflict'><authentication><member>sha256</member></authentication><hash><member>sha1</member></hash></entry>
    </ike-crypto-profiles></crypto-profiles></ike></network></shared></config>"""
    profiles = {item.name: item for item in build_panos_config(source).vpn.ike_crypto_profiles}

    assert profiles["hash-only"].authentication_algorithms == ["sha256", "sha384"]
    assert "authentication_algorithms" in profiles["hash-only"].explicit_fields
    assert profiles["authentication-only"].authentication_algorithms == ["sha1"]
    assert profiles["empty"].authentication_algorithms == []
    assert profiles["conflict"].authentication_algorithms == ["sha256"]
    assert profiles["conflict"].raw_extra["hash"] == {"member": "sha1"}


def test_ipsec_proxy_ids_extract_both_auto_key_families_without_manual_secrets():
    secret = "manual-key-secret"
    source = f"""<config><shared><network><ipsec><entry name='vpn-main'>
      <auto-key>
        <proxy-id><entry name='proxy-v4'><local>10.0.0.0/24</local><remote>10.1.0.0/24</remote><protocol>tcp</protocol><protocol-number>6</protocol-number><local-port>443</local-port><remote-port>8443</remote-port></entry></proxy-id>
        <proxy-id-v6><entry name='proxy-v6'><local>2001:db8:1::/64</local><remote>2001:db8:2::/64</remote><protocol>any</protocol></entry></proxy-id-v6>
      </auto-key>
      <manual-key><key>{secret}</key></manual-key>
    </entry></ipsec></network></shared></config>"""
    config = build_panos_config(source)

    tunnel = config.vpn.ipsec_tunnels[0]
    v4, v6 = tunnel.proxy_ids
    assert tunnel.manual_key_configured is True
    assert (v4.address_family, v4.local, v4.remote, v4.protocol, v4.protocol_number, v4.local_port, v4.remote_port) == ("ipv4", "10.0.0.0/24", "10.1.0.0/24", "tcp", "6", "443", "8443")
    assert (v6.address_family, v6.local, v6.remote, v6.protocol) == ("ipv6", "2001:db8:1::/64", "2001:db8:2::/64", "any")
    assert "manual_key_configured" in tunnel.explicit_fields


def test_vpn_unknown_source_is_retained_separately():
    config = build_panos_config("<config><shared><network><ipsec><entry name='vpn'><future-setting>retain-me</future-setting></entry></ipsec></network></shared></config>")
    assert config.vpn.ipsec_tunnels[0].raw_extra["future-setting"] == "retain-me"


def test_missing_manual_key_stays_unconfigured_and_proxy_family_is_structural():
    config = build_panos_config("""<config><shared><network><ipsec><entry name='vpn'>
      <auto-key><proxy-id><entry name='v4'/></proxy-id><proxy-id-v6><entry name='v6'/></proxy-id-v6></auto-key>
    </entry></ipsec></network></shared></config>""")
    tunnel = config.vpn.ipsec_tunnels[0]
    assert tunnel.manual_key_configured is None
    assert "manual_key_configured" not in tunnel.explicit_fields
    assert [(item.address_family, "address_family" in item.explicit_fields) for item in tunnel.proxy_ids] == [("ipv4", False), ("ipv6", False)]


def test_reference_shaped_nested_proxy_protocol_and_auto_key_profile():
    config = build_panos_config("""<config><shared><network><ipsec><entry name='vpn'>
      <auto-key><ipsec-crypto-profile>ipsec-strong</ipsec-crypto-profile>
        <proxy-id><entry name='tcp'><protocol><tcp><local-port>443</local-port><remote-port>8443</remote-port><future-setting>retain-me</future-setting></tcp></protocol></entry>
          <entry name='udp'><protocol><udp><local-port>53</local-port></udp></protocol></entry>
          <entry name='any'><protocol><any/></protocol></entry>
          <entry name='number'><protocol><number>47</number></protocol></entry></proxy-id>
      </auto-key></entry></ipsec></network></shared></config>""")
    tunnel = config.vpn.ipsec_tunnels[0]
    assert tunnel.ipsec_crypto_profile == "ipsec-strong"
    assert "ipsec_crypto_profile" in tunnel.explicit_fields
    assert [(item.protocol, item.protocol_number, item.local_port, item.remote_port) for item in tunnel.proxy_ids] == [
        ("tcp", None, "443", "8443"), ("udp", None, "53", None), ("any", None, None, None), (None, "47", None, None)
    ]
    assert tunnel.proxy_ids[0].raw_extra["protocol"]["tcp"]["future-setting"] == "retain-me"
    assert {"protocol", "local_port", "remote_port"} <= tunnel.proxy_ids[0].explicit_fields
    assert "protocol_number" in tunnel.proxy_ids[3].explicit_fields
    assert not config.extraction_issues


def test_unsupported_proxy_shape_is_retained_as_source_only_evidence():
    config = build_panos_config("""<config><shared><network><ipsec><entry name='vpn'>
      <auto-key><proxy-id><entry name='proxy'><protocol><tcp><local-port><member>443</member></local-port></tcp></protocol></entry></proxy-id></auto-key>
    </entry></ipsec></network></shared></config>""")
    assert [tunnel.name for tunnel in config.vpn.ipsec_tunnels] == ["vpn"]
    proxy_records = [record for record in config.source_inventory if record.kind == "proxy-id"]
    assert len(proxy_records) == 1
    assert "<local-port><member>443</member></local-port>" in (proxy_records[0].raw_xml or "")
    assert config.source_accounting.domain_statuses["ipsec_proxy_id"] == ("SOURCE_ONLY",)


def test_vpn_inspector_reads_zone_membership_from_canonical_topology_edges():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><devices><entry name='fw'><vsys><entry name='vsys1'><network>
      <interface><tunnel><units><entry name='tunnel.1'/></units></tunnel></interface>
      <zone><entry name='vpn-zone'><network><layer3><member>tunnel.1</member></layer3></network></entry></zone>
      <virtual-router><entry name='vr-main'><interface><member>tunnel.1</member></interface></entry></virtual-router>
      <ipsec><entry name='vpn'><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec>
    </network></entry></vsys></entry></devices></config>""")
    from fwmigrate.vendors.palo_alto.vpn_inspector import build_paloalto_vpn_inspector

    [row] = build_paloalto_vpn_inspector(analysis.config, analysis.relationships, analysis.transformations)
    assert row["binding"]["zones"] == ["vpn-zone"]
    assert row["binding"]["virtual_routers"] == ["vr-main"]


def test_vpn_inspector_uses_canonical_crypto_reference_resolution():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><shared><network>
      <ike><gateway><entry name='gw'><ike-version>ikev2</ike-version><ikev2-crypto-profile>ike-strong</ikev2-crypto-profile></entry></gateway>
        <crypto-profiles><ike-crypto-profiles><entry name='ike-strong'><encryption><member>aes-256-cbc</member></encryption><hash><member>sha256</member></hash></entry></ike-crypto-profiles></crypto-profiles></ike>
      <ipsec><entry name='vpn'><auto-key><ike-gateway><member>gw</member></ike-gateway></auto-key></entry></ipsec>
    </network></shared></config>""")
    from fwmigrate.vendors.palo_alto.vpn_inspector import build_paloalto_vpn_inspector

    [row] = build_paloalto_vpn_inspector(analysis.config, analysis.relationships, analysis.transformations)
    [gateway] = row["phase1"]["ike_gateways"]
    assert gateway["ike_crypto_encryption"] == ["aes-256-cbc"]
    assert gateway["ike_crypto_auth"] == ["sha256"]


def test_vpn_inspector_keeps_same_named_topology_objects_device_scoped():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><devices>
      <entry name='fw-a' serial='SER-A'><vsys><entry name='vsys1'><network>
        <interface><tunnel><units><entry name='tunnel.1'/></units></tunnel></interface>
        <zone><entry name='vpn-zone'><network><layer3><member>tunnel.1</member></layer3></network></entry></zone>
        <virtual-router><entry name='vr'><interface><member>tunnel.1</member></interface></entry></virtual-router>
        <ipsec><entry name='vpn'><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec>
      </network></entry></vsys></entry>
      <entry name='fw-b' serial='SER-B'><vsys><entry name='vsys1'><network>
        <interface><tunnel><units><entry name='tunnel.1'/></units></tunnel></interface>
        <zone><entry name='vpn-zone'><network><layer3><member>tunnel.1</member></layer3></network></entry></zone>
        <virtual-router><entry name='vr'><interface><member>tunnel.1</member></interface></entry></virtual-router>
        <ipsec><entry name='vpn'><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec>
      </network></entry></vsys></entry>
    </devices></config>""")
    from fwmigrate.vendors.palo_alto.vpn_inspector import build_paloalto_vpn_inspector

    rows = build_paloalto_vpn_inspector(analysis.config, analysis.relationships, analysis.transformations)
    assert len(rows) == 2
    bindings_by_scope = {row["scope"]: row["binding"] for row in rows}
    assert bindings_by_scope["vsys:vsys1:device:SER-A"]["zones"] == ["vpn-zone"]
    assert bindings_by_scope["vsys:vsys1:device:SER-A"]["virtual_routers"] == ["vr"]
    assert bindings_by_scope["vsys:vsys1:device:SER-B"]["zones"] == ["vpn-zone"]
    assert bindings_by_scope["vsys:vsys1:device:SER-B"]["virtual_routers"] == ["vr"]


def test_ike_id_scalar_compatibility_and_unverified_subtree_preservation():
    config = build_panos_config("""<config><shared><network><ike><gateway>
      <entry name='scalar'><local-id>vpn-id</local-id><peer-id>peer-id</peer-id></entry>
      <entry name='structured'><local-id><future-identifier-leaf>retain-id</future-identifier-leaf></local-id></entry>
    </gateway></ike></network></shared></config>""")
    scalar, structured = config.vpn.ike_gateways
    assert scalar.local_id == "vpn-id" and scalar.peer_id == "peer-id"
    assert structured.local_id is None
    assert structured.raw_extra["local-id"]["future-identifier-leaf"] == "retain-id"


def test_manual_key_container_without_key_material_does_not_claim_configured():
    config = build_panos_config("""<config><shared><network><ipsec><entry name='vpn'>
      <manual-key><esp><encryption><algorithm>aes-256-cbc</algorithm></encryption></esp></manual-key>
    </entry></ipsec></network></shared></config>""")
    tunnel = config.vpn.ipsec_tunnels[0]
    assert tunnel.manual_key_configured is None
    assert "manual_key_configured" not in tunnel.explicit_fields


def test_globalprotect_xml_reaches_typed_portal_and_gateway():
    config = build_panos_config("""<config><shared><network><global-protect>
      <portal><entry name='portal-main'><ssl-tls-service-profile>ssl-profile</ssl-tls-service-profile><certificate-profile>portal-cert</certificate-profile>
        <client-config><entry name='managed'><internal-host-detection><ip-address>10.0.0.10</ip-address><hostname>inside.example</hostname></internal-host-detection><gateways><entry><gateway-type>external</gateway-type><gateway>gateway-main</gateway><priority>1</priority></entry></gateways><authentication-override><cookie-encrypt-decrypt><password>portal-password</password></cookie-encrypt-decrypt></authentication-override><agent-ui-settings><show-logout>yes</show-logout></agent-ui-settings><hip-collection-settings><enabled>yes</enabled></hip-collection-settings><agent-configuration><passcode>agent-passcode</passcode></agent-configuration><app-configuration><setting>keep</setting></app-configuration></entry></client-config>
        <clientless-vpn><hostname>vpn.example</hostname><security-zone>vpn</security-zone><login-lifetime>8</login-lifetime></clientless-vpn>
      </entry></portal>
      <gateway><entry name='gateway-main'><tunnel-mode>yes</tunnel-mode><local-interface>ethernet1/1</local-interface><local-address>192.0.2.1</local-address><client-authentication><entry name='users'><operating-system>Windows</operating-system><authentication-profile>ldap</authentication-profile><auto-retrieve-passcode>yes</auto-retrieve-passcode><password>gateway-password</password></entry></client-authentication><remote-user-tunnel><entry name='tunnel'><ip-pools><member>pool-a</member></ip-pools><authentication-server-ip-pools><member>auth-pool</member></authentication-server-ip-pools><split-tunneling><include-domains><member>example.com</member></include-domains></split-tunneling><no-direct-access-to-local-network>yes</no-direct-access-to-local-network><retrieve-framed-ip>no</retrieve-framed-ip></entry></remote-user-tunnel></entry></gateway>
    </global-protect></network></shared></config>""")

    portal = config.vpn.globalprotect_portals[0]
    gateway = config.vpn.globalprotect_gateways[0]
    assert portal.name == "portal-main"
    assert portal.ssl_tls_service_profile == "ssl-profile"
    assert portal.certificate_profile == "portal-cert"
    assert portal.client_configs[0].internal_host_detection_ip == "10.0.0.10"
    assert portal.client_configs[0].internal_host_detection_hostname == "inside.example"
    assert portal.client_configs[0].gateways[0].gateway == "gateway-main"
    assert portal.client_configs[0].authentication_override["cookie-encrypt-decrypt"]["password"] == "[REDACTED]"
    assert portal.clientless_vpn.hostname == "vpn.example"
    assert gateway.name == "gateway-main"
    assert gateway.tunnel_mode == "yes"
    assert gateway.local_interface == "ethernet1/1"
    assert gateway.local_address == "192.0.2.1"
    assert gateway.client_authentication[0].authentication_profile == "ldap"
    assert gateway.client_authentication[0].raw_extra["password"] == "[REDACTED]"
    assert gateway.remote_user_tunnels[0].ip_pools == ["pool-a"]
    assert gateway.remote_user_tunnels[0].split_tunneling["include-domains"]["member"] == "example.com"


def test_selected_globalprotect_roots_and_nested_shapes_are_typed():
    config = build_panos_config("""<config><shared><global-protect>
      <global-protect-portal><entry name='portal-selected'><client-config><configs><entry name='managed'>
        <internal-host-detection><ip-address>10.0.0.20</ip-address><hostname>inside.example</hostname></internal-host-detection>
        <agent-ui><show-logout>yes</show-logout></agent-ui><hip-collection><enabled>yes</enabled></hip-collection>
        <agent-config><portal-setting>yes</portal-setting></agent-config><gp-app-config><setting>keep</setting></gp-app-config>
        <authentication-override><cookie-encrypt-decrypt><password>SECRET</password></cookie-encrypt-decrypt></authentication-override>
        <gateways><entry><gateway-type>external</gateway-type><gateway>gateway-selected</gateway></entry></gateways><future-client>keep-client</future-client>
      </entry></configs></client-config><clientless-vpn><max-user>500</max-user><login-lifetime><hours>8</hours></login-lifetime><inactivity-logout><minutes>20</minutes></inactivity-logout></clientless-vpn><future-portal>keep-portal</future-portal></entry></global-protect-portal>
      <global-protect-gateway><entry name='gateway-selected'><tunnel-mode>yes</tunnel-mode><local-address><interface>ethernet1/2</interface><ip-address-family>ipv4_ipv6</ip-address-family><future-address>keep-address</future-address></local-address>
        <client-auth><entry name='users'><os>Windows</os><authentication-profile>ldap</authentication-profile><auto-retrieve-passcode>yes</auto-retrieve-passcode></entry></client-auth>
        <remote-user-tunnel-configs><entry name='remote'><authentication-server-ip-pool><member>auth-pool</member></authentication-server-ip-pool><retrieve-framed-ip-address>yes</retrieve-framed-ip-address><no-direct-access-to-local-network>no</no-direct-access-to-local-network><split-tunneling><include-domains><member>example.com</member></include-domains></split-tunneling></entry></remote-user-tunnel-configs>
      </entry></global-protect-gateway>
    </global-protect></shared></config>""")
    portal, = config.vpn.globalprotect_portals
    gateway, = config.vpn.globalprotect_gateways
    client = portal.client_configs[0]
    assert client.name == "managed" and client.internal_host_detection_ip == "10.0.0.20"
    assert client.agent_ui_settings["show-logout"] == "yes"
    assert client.hip_collection_settings["enabled"] == "yes"
    assert client.agent_configuration["portal-setting"] == "yes"
    assert client.app_configuration["setting"] == "keep"
    assert portal.clientless_vpn.maximum_users == "500"
    assert (portal.clientless_vpn.login_lifetime, portal.clientless_vpn.login_lifetime_unit) == ("8", "hours")
    assert (portal.clientless_vpn.inactivity_logout, portal.clientless_vpn.inactivity_logout_unit) == ("20", "minutes")
    assert portal.raw_extra["future-portal"] == "keep-portal" and client.raw_extra["future-client"] == "keep-client"
    assert gateway.local_interface == "ethernet1/2" and gateway.local_address is None
    assert gateway.ip_address_family == "ipv4_ipv6"
    assert gateway.client_authentication[0].operating_system == "Windows"
    tunnel = gateway.remote_user_tunnels[0]
    assert tunnel.authentication_server_ip_pools == ["auth-pool"]
    assert tunnel.retrieve_framed_ip == "yes" and tunnel.no_direct_access_to_local_network == "no"
    assert tunnel.split_tunneling["include-domains"]["member"] == "example.com"
    assert gateway.raw_extra["local-address"]["future-address"] == "keep-address"


def test_globalprotect_explicit_empty_pool_lists_remain_empty():
    config = build_panos_config("""<config><shared><global-protect><global-protect-gateway><entry name='gateway'>
      <remote-user-tunnel-configs><entry name='remote'>
        <ip-pools/><authentication-server-ip-pools/>
      </entry></remote-user-tunnel-configs>
    </entry></global-protect-gateway></global-protect></shared></config>""")
    tunnel = config.vpn.globalprotect_gateways[0].remote_user_tunnels[0]
    assert tunnel.ip_pools == []
    assert tunnel.authentication_server_ip_pools == []
    assert {"ip_pools", "authentication_server_ip_pools"} <= tunnel.explicit_fields


def test_portal_nested_auth_binding_ssl_and_split_tunnel_include_domains_are_typed():
    config = build_panos_config("""<config><shared>
      <global-protect><global-protect-portal><entry name='portal'>
        <portal-config><local-address><interface>ethernet1/1</interface><ip><ipv4>192.0.2.10</ipv4></ip></local-address>
          <client-auth><entry name='client'><os>Windows</os><authentication-profile>auth-sequence</authentication-profile><auto-retrieve-passcode>yes</auto-retrieve-passcode></entry></client-auth>
          <ssl-tls-service-profile>portal-tls</ssl-tls-service-profile><future-portal-setting>retain</future-portal-setting>
        </portal-config>
      </entry></global-protect-portal><global-protect-gateway><entry name='gateway'>
        <remote-user-tunnel-configs><entry name='remote'><split-tunneling><include-domains><list><entry name='corp.example'/><entry name='apps.example'/></list></include-domains><exclude-domains><list><entry name='public.example'/></list></exclude-domains></split-tunneling></entry></remote-user-tunnel-configs>
      </entry></global-protect-gateway></global-protect>
      <authentication-sequence><entry name='auth-sequence'/></authentication-sequence>
    </shared></config>""")
    portal = config.vpn.globalprotect_portals[0]
    assert (portal.local_interface, portal.local_ip, portal.ssl_tls_service_profile) == ("ethernet1/1", "192.0.2.10", "portal-tls")
    assert portal.client_authentication[0].authentication_profile == "auth-sequence"
    assert portal.client_authentication[0].operating_system == "Windows"
    assert portal.raw_extra["portal-config"]["future-portal-setting"] == "retain"
    tunnel = config.vpn.globalprotect_gateways[0].remote_user_tunnels[0]
    assert tunnel.split_tunnel_include_domains == ["corp.example", "apps.example"]
    assert tunnel.split_tunneling["include-domains"]["list"]["entry"][0]["@attributes"]["name"] == "corp.example"
