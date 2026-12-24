"""PAN-OS schema registry definitions (network)."""

from __future__ import annotations

from .shared import _spec

_spec("interface_import", ("import", "network", "interface"), members=("member",), field_map={"member": "interfaces"})

_spec("virtual_router_import", ("import", "network", "virtual-router"), members=("member",), field_map={"member": "virtual_routers"})

_spec("zone", ("zone", "entry"), scalar=("network-type", "zone-protection-profile", "packet-buffer-protection", "network-inspection", "pre-nat-user-identification", "pre-nat-device-identification", "pre-nat-source-policy-lookup", "pre-nat-source-ip-downstream", "log-setting", "user-identification", "device-identification", "enable-user-identification", "enable-device-identification"), members=("user-acl-include", "user-acl-exclude", "device-acl-include", "device-acl-exclude"), nested=("network", "user-acl", "device-acl"), field_map={"network-type": "network_type", "zone-protection-profile": "zone_protection_profile", "packet-buffer-protection": "packet_buffer_protection", "network-inspection": "network_inspection", "pre-nat-user-identification": "pre_nat_user_identification", "pre-nat-device-identification": "pre_nat_device_identification", "pre-nat-source-policy-lookup": "pre_nat_source_policy_lookup", "pre-nat-source-ip-downstream": "pre_nat_source_ip_downstream", "log-setting": "log_setting", "enable-user-identification": "user_identification", "enable-device-identification": "device_identification", "user-acl-include": "user_acl_include", "user-acl-exclude": "user_acl_exclude", "device-acl-include": "device_acl_include", "device-acl-exclude": "device_acl_exclude", "network": "members"})

_spec("management_profile", ("profiles", "interface-management-profile", "entry"),
      scalar=("ping", "https", "ssh", "snmp", "http", "telnet", "http-ocsp", "response-pages",
              "userid-service", "userid-syslog-listener-ssl", "userid-syslog-listener-udp"),
      nested=("permitted-ip",), field_map={"permitted-ip": "permitted_ips"})

for _family in ("ethernet", "aggregate-ethernet", "loopback", "tunnel", "vlan"):
    _spec(f"interface_{_family}", (_family, "entry"), scalar=("comment", "link-state", "speed", "duplex", "vlan", "lldp", "aggregate-group", "interface-management-profile"), nested=("layer3", "layer2", "virtual-wire", "tap", "ha", "decrypt-mirror"), field_map={"link-state": "link_state", "lldp": "lldp_enable", "aggregate-group": "aggregate_group", "interface-management-profile": "management_profile"})

_spec("ipsec_tunnel", ("ipsec", "entry"), scalar=("tunnel-interface", "ipsec-crypto-profile", "tunnel-monitor", "global-protect-satellite", "disabled"), nested=("auto-key", "manual-key", "proxy-id"), field_map={"tunnel-interface": "tunnel_interface", "ipsec-crypto-profile": "ipsec_crypto_profile", "tunnel-monitor": "tunnel_monitor", "global-protect-satellite": "globalprotect_satellite"})

_spec("ike_gateway", ("ike", "gateway", "entry"), scalar=("disabled", "local-interface", "local-ip", "peer-address-type", "peer-address", "ike-version", "ikev1-exchange-mode", "ikev1-crypto-profile", "ikev2-crypto-profile", "ikev2-require-cookie", "authentication-method", "ikev1-dpd-enabled", "ikev1-dpd-interval", "ikev1-dpd-retry", "ikev2-dpd-enabled", "ikev2-dpd-interval", "nat-traversal", "nat-traversal-keepalive", "nat-traversal-udp-checksum", "passive-mode", "fragmentation"), nested=("authentication", "local-id", "peer-id"))

_spec("ike_crypto_profile", ("ike-crypto-profiles", "entry"), nested=("encryption", "authentication", "hash", "dh-group", "lifetime"))

_spec("ipsec_crypto_profile", ("ipsec-crypto-profiles", "entry"), nested=("protocol", "esp", "ah", "dh-group", "lifetime"))

_spec("dhcp_server", ("dhcp", "entry"), scalar=("interface", "mode", "probe-ip", "lease-type", "lease-timeout", "inheritance-source", "gateway", "subnet-mask", "dns-primary", "dns-secondary", "pop3-server", "smtp-server", "dns-suffix"), nested=("wins", "ntp", "ip-pool", "reservations", "options", "relay"), field_map={"probe-ip": "probe_ip", "lease-type": "lease_type", "lease-timeout": "lease_timeout", "inheritance-source": "inheritance_source", "subnet-mask": "subnet_mask", "dns-primary": "dns_primary", "dns-secondary": "dns_secondary", "pop3-server": "pop3_server", "smtp-server": "smtp_server", "dns-suffix": "dns_suffix", "ip-pool": "ip_pools"})

_spec("dhcp_interface", ("dhcp", "interface", "entry"), scalar=("mode", "probe-ip", "lease-type", "lease-timeout", "inheritance-source", "gateway", "subnet-mask", "dns-primary", "dns-secondary", "pop3-server", "smtp-server", "dns-suffix"), nested=("server", "wins", "ntp", "ip-pool", "reservations", "options", "relay"), field_map={"probe-ip": "probe_ip", "lease-type": "lease_type", "lease-timeout": "lease_timeout", "inheritance-source": "inheritance_source", "subnet-mask": "subnet_mask", "dns-primary": "dns_primary", "dns-secondary": "dns_secondary", "pop3-server": "pop3_server", "smtp-server": "smtp_server", "dns-suffix": "dns_suffix", "ip-pool": "ip_pools"})

_spec("sdwan_interface_profile", ("interface-profile", "entry"), scalar=("link-tag", "link-type", "vpn-data-tunnel-support", "maximum-download", "maximum-upload", "error-correction", "path-monitoring", "vpn-failover-metric", "probe-frequency", "probe-idle-time", "failback-hold-time", "comment"))

_spec("sdwan_path_quality_profile", ("path-quality-profile", "entry"), scalar=("latency-threshold", "latency-sensitivity", "packet-loss-threshold", "packet-loss-sensitivity", "jitter-threshold", "jitter-sensitivity"))

_spec("sdwan_traffic_distribution_profile", ("traffic-distribution-profile", "entry"), scalar=("distribution-mode",), nested=("link",))

_spec("sdwan_saas_quality_profile", ("saas-quality-profile", "entry"), scalar=("monitor-mode", "probe-configuration"), members=("target",), field_map={"monitor-mode": "monitor_mode", "probe-configuration": "probe_configuration", "target": "targets"})

_spec("sdwan_error_correction_profile", ("error-correction-profile", "entry"), scalar=("activation-threshold", "mode"))

_spec("sdwan_interface_profile_cli", ("sdwan-interface-profile", "entry"), scalar=("link-tag", "link-type", "vpn-data-tunnel-support", "maximum-download", "maximum-upload", "error-correction", "path-monitoring", "vpn-failover-metric", "probe-frequency", "probe-idle-time", "failback-hold-time", "comment"))

_spec("sdwan_path_quality_profile_cli", ("sdwan-path-quality", "entry"), nested=("metric",))

_spec("sdwan_traffic_distribution_profile_cli", ("sdwan-traffic-distribution", "entry"), scalar=("traffic-distribution",), nested=("link-tags",))

_spec("sdwan_saas_quality_profile_cli", ("sdwan-saas-quality", "entry"), nested=("monitor-mode",))

_spec("sdwan_error_correction_profile_cli", ("sdwan-error-correction", "entry"), scalar=("activation-threshold",), nested=("mode",))

_spec("globalprotect_portal", ("global-protect", "portal", "entry"), scalar=("ssl-tls-service-profile", "certificate-profile", "clientless-vpn-enabled"), nested=("portal-config", "client-config", "clientless-vpn"), field_map={"ssl-tls-service-profile": "ssl_tls_service_profile", "certificate-profile": "certificate_profile", "clientless-vpn-enabled": "clientless_vpn_enabled", "client-config": "client_configs", "clientless-vpn": "clientless_vpn"})

_spec("globalprotect_gateway", ("global-protect", "gateway", "entry"), scalar=("tunnel-mode", "local-interface", "local-address", "ip-address-family", "ssl-tls-service-profile", "certificate-profile"), nested=("client-authentication", "remote-user-tunnel"), field_map={"tunnel-mode": "tunnel_mode", "local-interface": "local_interface", "local-address": "local_address", "ip-address-family": "ip_address_family", "ssl-tls-service-profile": "ssl_tls_service_profile", "certificate-profile": "certificate_profile", "client-authentication": "client_authentication", "remote-user-tunnel": "remote_user_tunnels"})

_spec("globalprotect_portal_selected", ("global-protect", "global-protect-portal", "entry"), scalar=("ssl-tls-service-profile", "certificate-profile", "clientless-vpn-enabled"), nested=("portal-config", "satellite-config", "client-config", "clientless-vpn"), field_map={"ssl-tls-service-profile": "ssl_tls_service_profile", "certificate-profile": "certificate_profile", "clientless-vpn-enabled": "clientless_vpn_enabled", "satellite-config": "satellite_config", "client-config": "client_configs", "clientless-vpn": "clientless_vpn"})

_spec("globalprotect_gateway_selected", ("global-protect", "global-protect-gateway", "entry"), scalar=("tunnel-mode", "ssl-tls-service-profile", "certificate-profile"), nested=("local-address", "client-auth", "remote-user-tunnel-configs", "roles"), field_map={"tunnel-mode": "tunnel_mode", "ssl-tls-service-profile": "ssl_tls_service_profile", "certificate-profile": "certificate_profile", "client-auth": "client_authentication", "remote-user-tunnel-configs": "remote_user_tunnels"})

_spec("globalprotect_gateway_tunnel_binding", ("network", "tunnel", "global-protect-gateway", "entry"), scalar=("tunnel-interface",), field_map={"tunnel-interface": "tunnel_interface"})

_spec("virtual_router", ("virtual-router", "entry"), members=("interface",), nested=("routing-table", "protocol", "bgp", "ospf", "ospfv3", "rip", "redistribution-profile", "ecmp", "admin-dists"), field_map={"interface": "interfaces", "bgp": "bgp", "ospf": "ospf", "ospfv3": "ospfv3", "rip": "rip", "redistribution-profile": "redistribution_profiles", "admin-dists": "admin_dists"})

_spec("logical_router", ("logical-router", "entry"), nested=("vrf",), field_map={"vrf": "vrfs"})

_spec("ha_config", ("deviceconfig", "high-availability"), scalar=("enabled",), nested=("mode", "group", "interface", "election-option", "state-synchronization", "monitoring"), field_map={"election-option": "election_option", "state-synchronization": "state_synchronization"})

_spec("vlan", ("network", "vlan", "entry"), scalar=("virtual-interface",), members=("interface",), nested=("mac",), field_map={"virtual-interface": "virtual_interface", "interface": "interfaces"})

_spec("virtual_wire", ("network", "virtual-wire", "entry"), scalar=("interface1", "interface2", "tag-allowed"), nested=("link-state-pass-through", "multicast-firewalling"), field_map={"tag-allowed": "tag_allowed", "link-state-pass-through": "link_state_pass_through", "multicast-firewalling": "multicast_firewalling"})

_spec("gre_tunnel", ("tunnel", "gre", "entry"), scalar=("tunnel-interface", "ttl", "copy-tos", "disabled"), nested=("local-address", "peer-address", "keep-alive"), field_map={"tunnel-interface": "tunnel_interface", "local-address": "local_address", "peer-address": "peer_address", "copy-tos": "copy_tos", "keep-alive": "keep_alive"})

_spec("dns_proxy", ("network", "dns-proxy", "entry"), members=("interface",), nested=("default", "cache", "tcp-queries", "domain-servers"), field_map={"interface": "interfaces", "tcp-queries": "tcp_queries", "domain-servers": "domain_servers"})

_spec("qos_interface", ("network", "qos", "interface", "entry"), nested=("regular-traffic", "tunnel-traffic"), field_map={"regular-traffic": "regular_traffic", "tunnel-traffic": "tunnel_traffic"})

_spec("monitor_profile", ("network", "profiles", "monitor-profile", "entry"), scalar=("interval", "threshold", "action"))

_spec("lldp_profile", ("network", "profiles", "lldp-profile", "entry"), scalar=("mode", "snmp-syslog-notification"), nested=("option-tlvs",), field_map={"snmp-syslog-notification": "snmp_syslog_notification", "option-tlvs": "option_tlvs"})

_spec("bfd_profile", ("network", "profiles", "bfd-profile", "entry"), scalar=("mode", "min-tx-interval", "min-rx-interval", "multiplier", "detection-mode", "hold-time"), field_map={"min-tx-interval": "min_tx_interval", "min-rx-interval": "min_rx_interval", "detection-mode": "detection_mode", "hold-time": "hold_time"})

_spec("gp_clientless_app", ("global-protect", "clientless-apps", "entry"), scalar=("app-url", "description"), field_map={"app-url": "app_url"})

_spec("gp_clientless_app_group", ("global-protect", "clientless-app-groups", "entry"), members=("members",), scalar=("description",))

_spec("gp_mdm", ("global-protect", "mdm", "entry"), scalar=("server", "port", "description"))

_spec("gp_app_crypto_profile", ("ike", "crypto-profiles", "global-protect-app-crypto-profiles", "entry"), members=("encryption", "authentication"))
