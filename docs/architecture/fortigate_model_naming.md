# FortiGate model naming

The canonical root is `model.config.FortiGateConfig`. Domain leaf modules own source records. The model keeps FortiOS command keys, source identities, scope and evidence unchanged.

## Module moves

These names record the earlier organisation phase. Family-specific modules were
subsequently consolidated into the canonical address-family models. See the
[final model architecture](fortigate_model_architecture.md) for current ownership.

- `source.py` → `config.py`
- `nat/ippool.py` → `nat/ip_pool.py`
- `nat/ippool6.py` → `nat/ip_pool_ipv6.py`
- `nat/vip6.py` → `nat/vip_ipv6.py`
- `network/dhcp6.py` → `network/dhcp_ipv6.py`
- `vpn/ssl.py` → `vpn/ssl_vpn.py`
- `routing/static.py` → `routing/static_route.py`

## Class names

- `FGConfig` → `FortiGateConfig`
- `FGPolicy` → `FGFirewallPolicy`
- `FGSDWAN` → `FGSDWANSettings`
- `FGSystemHA` → `FGHASettings`
- `FGSystemGlobal` → `FGGlobalSettings`
- `FGSystemDNS` → `FGDNSSettings`
- `FGSystemNTP` → `FGNTPSettings`
- `FGRouterBGP` → `FGBGPSettings`
- `FGRouterOSPF` → `FGOSPFSettings`
- `FGRouterOSPF6` → `FGOSPFv3Settings`
- `FGRouterRIP` → `FGRIPSettings`
- `FGSystemIKE` → `FGIKESettings`
- `FGUserSetting` → `FGUserSettings`
- `FGUserGuest` → `FGGuestUser`
- `FGFSSOPolling` → `FGFSSOPollingEntry`
- `FGSyslogSetting` → `FGSyslogSettings`
- `FGLogSetting` → `FGLogSettings`
- `FGLogMemorySetting` → `FGLogMemorySettings`
- `FGLogDiskSetting` → `FGLogDiskSettings`
- `FGFortiAnalyzerSetting` → `FGFortiAnalyzerSettings`
- `FGLogFortiGuardSetting` → `FGLogFortiGuardSettings`
- `FGIPPool6` → `FGIPv6Pool`
- `FGVIP6` → `FGIPv6VIP`
- `FGVIPGroup6` → `FGIPv6VIPGroup`

## Root collections

The mappings below record Phase 3 names. Phase 4 consolidated the four
family-specific collections into `ip_pools`, `vips`, `vip_groups` and
`dhcp_servers`. See [model architecture](fortigate_model_architecture.md).

- `policies` → `firewall_policies`
- `central_snat` → `central_snat_rules`
- `protocol_options` → `protocol_options_profiles`
- `fortigate_auth_rules` → `authentication_rules`
- `auth_schemes` → `authentication_schemes`
- `internet_service_custom` → `custom_internet_services`
- `ha_config` → `ha_settings`
- `sdwans` → `sdwan_settings`
- `system_global` → `global_settings`
- `system_dns` → `dns_settings`
- `system_ntp` → `ntp_settings`
- `system_ike` → `ike_settings`
- `router_bgp` → `bgp_settings`
- `router_ospf` → `ospf_settings`
- `router_ospf6` → `ospf_ipv6_settings`
- `router_rip` → `rip_settings`
- `aspath_lists` → `as_path_lists`
- `system_ipam` → `ipam_settings`
- `system_netflow` → `netflow_settings`
- `webfilter_profiles` → `web_filter_profiles`
- `webfilter_search_engines` → `web_filter_search_engines`
- `webfilter_local_categories` → `web_filter_local_categories`
- `webfilter_local_ratings` → `web_filter_local_ratings`
- `webfilter_overrides` → `web_filter_overrides`
- `urlfilter_tables` → `url_filter_tables`
- `dnsfilter_profiles` → `dns_filter_profiles`
- `emailfilter_profiles` → `email_filter_profiles`
- `fsso_pollings` → `fsso_polling_entries`
- `ip_pools6` → `ip_pools_ipv6`
- `vips6` → `vips_ipv6`
- `vip_groups6` → `vip_groups_ipv6`
- `dhcp6_servers` → `dhcp_servers_ipv6`
- `address6_templates` → `address_templates_ipv6`
- `fctems` → `forticlient_ems_entries`
- `system_storages` → `system_storage_entries`

## Compatibility and source evidence

The public `fwmigrate.vendors.fortigate.FGConfig` export remains an alias of `FortiGateConfig` for callers of the previously published vendor package API. Internal code imports the canonical class. The old model modules and flat field names are retired.

Collection snapshots store sanitized vendor source text and reconstruct the model on import. Their envelope and version remain unchanged. Report section IDs, Excel columns and conversion identifiers remain stable. Report adapters explicitly map section IDs to renamed model collections.

Fortinet identifies `router ospf6` as IPv6 OSPF. See the [FortiOS CLI reference](https://docs.fortinet.com/document/fortigate/7.2.7/cli-reference/521620) and [OSPFv3 guide](https://docs.fortinet.com/document/fortigate/8.0.0/administration-guide/106098/ospfv3-and-ipv6).
