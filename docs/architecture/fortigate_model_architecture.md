# FortiGate source model architecture

`FortiGateConfig` owns 14 domain aggregates. Each source collection has one
owner. Extraction populates these aggregates before relationships, transforms,
validation and presentation read them.

## Domain ownership

The authoritative mapping is in
[model/_collections.py](../../src/fwmigrate/vendors/fortigate/model/_collections.py).
The table lists the root domain and its source collections.

| Domain | Collections |
| --- | --- |
| `system` | `global_settings`, `system_settings`, `dns_settings`, `dns_databases`, `ntp_settings`, `ha_settings`, `administrators`, `admin_profiles`, `snmp_sysinfo`, `snmp_communities`, `snmp_users`, `fortiguard`, `email_alert_settings`, `email_servers`, `session_ttl_ports`, `on_demand_sniffers`, `affinity_interrupts`, `serial_ports`, `system_storage_entries` |
| `network` | `interfaces`, `zones`, `dhcp_servers`, `sdwan_settings`, `virtual_wan_links`, `ipam_settings`, `sdn_proxies`, `fortiextenders`, `per_ip_shapers`, `shaping_policies`, `shaping_profiles`, `traffic_classes`, `traffic_shapers` |
| `routing` | `static_routes`, `router_access_lists`, `router_settings`, `bgp_settings`, `ospf_settings`, `ospf_ipv6_settings`, `rip_settings`, `policy_routes`, `prefix_lists`, `route_maps`, `as_path_lists`, `community_lists`, `router_multicast` |
| `firewall` | `firewall_policies`, `security_policies`, `proxy_policies`, `local_in_policies`, `dos_policies`, `multicast_policies`, `session_helpers` |
| `objects` | `addresses`, `address_groups`, `wildcard_fqdns`, `multicast_addresses`, `services`, `service_groups`, `service_categories`, `schedule_groups`, `one_time_schedules`, `recurring_schedules`, `internet_service_names`, `custom_internet_services`, `external_resources`, `proxy_addresses`, `address_templates_ipv6`, `firewall_regions`, `vendor_macs` |
| `nat` | `vips`, `vip_groups`, `ip_pools`, `central_snat_rules`, `ldb_monitors` |
| `vpn` | `ipsec_phase1`, `ipsec_phase2`, `ipsec_policy_phase1`, `ipsec_policy_phase2`, `ike_settings`, `ssl_vpn_settings`, `ssl_vpn_realms`, `ssl_vpn_clients`, `ssl_vpn_user_bookmarks`, `ssl_vpn_user_group_bookmarks`, `ssl_vpn_portals`, `ssl_vpn_host_check_software` |
| `security` | `ips_sensors`, `ips_settings`, `ips_dos_profiles`, `profile_groups`, `protocol_options_profiles`, `antivirus_profiles`, `antivirus_settings`, `web_filter_profiles`, `web_filter_search_engines`, `url_filter_tables`, `web_filter_local_categories`, `web_filter_local_ratings`, `web_filter_overrides`, `dns_filter_profiles`, `dns_domain_filter_tables`, `application_lists`, `file_filter_profiles`, `email_filter_profiles`, `voip_profiles`, `waf_profiles`, `ssl_ssh_profiles`, `dlp_profiles`, `dlp_dependencies`, `icap_profiles`, `virtual_patch_profiles` |
| `identity` | `local_users`, `user_groups`, `fsso_groups`, `guest_users`, `authentication_rules`, `authentication_schemes`, `auth_policies`, `ldap_servers`, `radius_servers`, `tacacs_servers`, `fsso_servers`, `fsso_polling_entries`, `fortitokens`, `user_settings`, `password_policies`, `system_password_policies`, `nac_policies`, `saml_servers`, `forticlient_ems_entries` |
| `switching` | `software_switches`, `virtual_switches`, `physical_switches`, `managed_switches`, `fortilink_settings`, `switch_port_policies`, `switch_8021x_policies`, `switch_local_access_policies`, `switch_lldp_profiles`, `switch_qos_policies`, `switch_vlan_policies` |
| `wireless` | `wireless_vaps`, `wireless_wtps`, `wtp_profiles`, `wids_profiles` |
| `logging` | `syslog_settings`, `log_memory_settings`, `log_disk_settings`, `log_settings`, `log_threat_weights`, `fortianalyzer_settings`, `log_fortiguard_settings`, `netflow_settings` |
| `certificates` | `certificates`, `kmip_servers`, `ssh_settings`, `ssh_local_cas`, `ssh_local_keys`, `kerberos_keytabs` |
| `automation` | `automation_triggers`, `automation_actions`, `automation_stitches` |

The root accepts nested domain input. Flat runtime properties and constructor
adaptation have been removed. Pydantic's default handling ignores unknown
constructor fields and rejects assignment to unknown fields. The public
`fwmigrate.vendors.fortigate.FGConfig` export remains an alias for the
previously published package API. Internal imports use `FortiGateConfig`.

## Source scope and identity

Scope distinguishes global, named VDOM and unknown evidence. Root is a named
VDOM. Native section path, edit key and parent identities preserve source
identity and ordering. Internal scope and identity fields are excluded from
ordinary model dumps. Unknown ownership remains unknown. Explicit, unset and
raw fields retain source evidence.

## Address families

VIPs, VIP groups, IP pools and DHCP servers each have one authoritative
collection with distinct IPv4 and IPv6 model variants. Mapping input requires
the address-family discriminator. CLI settings with the same name remain raw
evidence. Family-specific readers use the projections in
[transform/address_families.py](../../src/fwmigrate/vendors/fortigate/transform/address_families.py).

## Persistence and reporting

Collection snapshots use `fwmigrate-collection-snapshot-v1` and retain
sanitized vendor source text. Import parses the source again to reconstruct
the model and its internal identity. The snapshot does not store flat model
collections. Report section IDs and Excel headers remain independent of model
field names. Report adapters map these public keys to domain collections.
