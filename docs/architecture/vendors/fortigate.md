# FortiGate Architecture

This guide documents the current FortiGate source pipeline: extraction, immutable source model, relationships, transformations, and reporting boundaries. For official FortiOS CLI syntax and version-specific semantic evidence, see [FortiGate technical references](../../references/vendor/fortigate.md).

## Pipeline Overview

```text
source text + metadata
          │
          ▼
   extraction / model ──► relationships / topology
          │                        │
          └──────────┬─────────────┘
                     ▼
           derived.py + context
        ┌────────┬────────┬────────┐
        ▼        ▼        ▼        ▼
   effective   NAT      VPN    services/policy
        └────────┴────────┴────────┘
                     ▼
       validation / Web / Excel / planners
```

- `FortiGateSourceReporter.analyze_source()` / `build_derived_views()` compose the full source analysis.
- Source models are immutable after extraction; relationships, transforms, and validation never mutate source state.
- Extraction owns the typed inventory, identity index and coverage result. The same objects feed relationship, validation and report projections.
- `DerivedViews.transformation_context` and `DerivedViews.references` are analysis-scoped and shared by downstream consumers.
- `transform/transformer.py` builds the transformation snapshot from the shared relationship and topology results.

## Source Model and Domain Ownership

`fwmigrate.vendors.fortigate.model.config.FortiGateConfig` owns 14 domain aggregates. Each source collection has one authoritative owner; the mapping is defined in [`model/_collections.py`](../../../src/fwmigrate/vendors/fortigate/model/_collections.py).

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

- `model/config.py` defines `FortiGateConfig`.
- Domain models may reference `common/` contracts and required field models. `common/` never depends on domain models. Models never import extraction, relationships, transforms, validation, or presentation code.
- VIPs, VIP groups, IP pools, and DHCP servers each use one collection with distinct IPv4 and IPv6 variants discriminated by address family. Family-specific readers use `model/address_families.py`.
- Collection snapshots (`fwmigrate-collection-snapshot-v1`) store sanitized source text and re-parse on import. Report section IDs and Excel headers are independent of model field names.

## Source Scope, Identity, and Extraction

- The parser builds the syntax tree and `SectionIndex` indexes it once. The Python command reducer applies primitive operations in source order using the CLI field shapes in the section registry. `evaluate_nodes` streams commands across source blocks and caches results by full path and native node IDs for the duration of extraction.
- The index uses an iterative traversal and stores borrowed native config views in `entries` and `by_path`. Paths exclude scope wrappers. Each entry separately retains CLI scope, VDOM, parent object names and the original CLI path.
- Entries visit edit children before direct config children, matching source inventory traversal. Duplicate blocks and empty sections remain in the index. Extraction owns any grouping of repeated edits.
- Index entries and node views are valid until the native tree is released after extraction. Consumers share the extraction-scoped index.
- `extraction/sections/` declares the unified section catalogue by domain. `extraction/registry.py` validates destinations, ownership and ordering. The same declarations supply typed coverage projections.
- `extraction/schema.py` infers primitive CLI shapes from explicitly listed fields on the target model at initialization. Explicit overrides retain known CLI fields and shapes that cannot be inferred. Internal identity and scope fields are excluded from inference.
- `extraction/generic.py` handles direct edit and config sections using the shared command evaluator and `source_model_kwargs`. Section declarations control identity, repeated edits, aliases and collection policy. Custom handlers under `extraction/<domain>/` handle nested or otherwise specialized structures. Coverage-only entries refer to their extraction owner and do not execute independently.
- The caller owns the native tree context and releases it on success or failure. The evaluation cache is scoped to extraction.
- `FGSourceIdentity` tracks `(scope, native path, object key, parent keys)`. Global, named VDOM (`root` is a named VDOM), and unknown scope remain distinct. Interface ownership can differ from lexical scope.
- `source_model_kwargs` retains explicit/unset fields and sanitized `raw_extra`; unknown paths remain source-only via `capture_source_objects`. Inventory redaction applies independently, including to unknown sections.
- Public entry points: `extract_fortigate_config(tree, *, metrics=None)` and `ExtractionResult`.
- `ExtractionResult` builds typed inventory, identity lookup, and model identity lookup together from one registry traversal. Coverage is finalized from those shared entries and captured source records.
- The source-object evidence and typed-model projections are separate consumers. They share the extraction-scoped command evaluation cache; evidence remains necessary for unsupported commands, unset values, and source-only records.
- Verify the extraction inventory against [`scripts/benchmarks/baselines/fortigate_extraction_inventory.json`](../../../scripts/benchmarks/baselines/fortigate_extraction_inventory.json) with:

```sh
python -m scripts.audits.audit_fortigate_extraction --check
```

## Relationships and Topology

Relationship results describe configured source state and evidence; they do not establish traffic reachability or policy permission.

| Responsibility | Canonical module |
| --- | --- |
| Reference contracts | `relationships/references/models.py` |
| Scoped candidate index | `relationships/references/index.py` |
| Ownership and visibility | `relationships/references/scope.py` |
| Typed resolution | `relationships/references/resolver.py` |
| Predefined selectors | `relationships/references/predefined.py` |
| Candidate registration | `relationships/references/registration.py` |
| Feature-specific selectors | `relationships/references/ipam.py`, `dns.py`, `internet_service.py`, `rules/` |
| Ordered reference occurrences | `relationships/references/occurrences.py`, `references/rules/common.py` |
| Analysis-scoped context | `relationships/dependencies.py` |
| Shared topology indexes | `relationships/topology/context.py` |
| Interface and VPN topology | `relationships/topology/interfaces.py` |
| Managed-switch topology | `relationships/topology/managed_switches.py` |
| SD-WAN topology and SLA | `relationships/topology/sdwan.py` |
| Broken-reference projection | `relationships/references/broken.py` |
| FSSO and admin group evidence | `relationships/identity.py` |
| SD-WAN display projections | `report_values.py` |
| Derived-view orchestration | `derived.py` |

- `ReferenceKey` separates visibility scope from optional `FGSourceIdentity` parent identity.
- The typed inventory supplies source identities to the relationship index and effective values. Relationship records retain each configured occurrence and its resolution.
- Validation deduplicates only findings with proven source identity and occurrence evidence. Distinct occurrences remain visible in reports.
- Duplicate candidates and unknown ownership remain unresolved/ambiguous rather than falling back to `root` or first-match selection.
- `where_used.py` and `policy_lookup.py` retain separate raw-group selector semantics distinct from the resolved-only dependency graph.
- Import direction: `model/` + `common/` → relationship contracts and rules → topology and derived projections → report consumers.

## Transformation Ownership

| Package or module | Owns | Does not own |
| --- | --- | --- |
| `fortios/` | Exact-release facts and native CLI references | Evidence selection or report formatting |
| `model/`, `extraction/` | Parsed source values, scope, identity, explicit/unset/raw evidence | Effective defaults or target policy |
| `relationships/` | Scope-aware reference and topology resolution, duplicate ambiguity | Source defaults or target-name mapping |
| `transform/effective_values/` | Evidence classification, versioned effective values, analysis index | Source mutation or migration proof |
| `transform/nat/` | Source policy SNAT, Central SNAT, and mode semantics | Live allocation, egress selection, or target precedence |
| `transform/vpn/` | Source IPsec selectors and SSL VPN observations | Tunnel reachability or target tunnel decisions |
| `transform/services/` | Native service protocol, port, and configured group semantics | Target naming or capability decisions |
| `transform/policies.py` | Typed source action/status evidence and conservative display semantics | Packet evaluation or migration planning |
| `transform/context.py` | Analysis-scoped indexes, modes, bounded memo, and counters | Cross-session/global cache state |
| `transform/transformer.py` | Canonical composition of domain transforms | Report rows or target CLI |
| `derived.py` | Composition of shared analysis views | Report rows or target CLI |
| `report_values.py`, `web_report/`, `export/` | Presentation of canonical derived/source values | Independent source default resolution |
| `conversion/fortigate_to_palo_alto/planning/` | Target capability, mapping, blocker, and target-rule decisions | Reimplementation of source transforms |
| `conversion/fortigate_to_palo_alto/approval.py` | Bind validation and dependency safety to the immutable target plan | CLI serialization or source analysis |
| `conversion/fortigate_to_palo_alto/rendering/` | Serialize approved commands and project the migration report | Independent dependency or fragment blocking |

## Verification

Regression baselines live under `scripts/benchmarks/baselines/` and are exercised by `tests/vendors/fortigate/`:

- `test_extraction_baseline.py`, `test_extraction_registry.py`
- `test_reference_registration.py`, `test_relationship_baseline.py`, `test_relationship_dependencies.py`
- `test_transformation_baseline.py`

## Performance and Lifecycle Decisions

- `CompactAST` owns the FortiGate section index. Native APIs return section paths and bounded inventory/path batches; Python `SectionIndex` is an adapter and retains wrapper identity for compatibility. Native index storage is included in `MemoryUsageBytes()` and is released with the AST.
- P3 typed inventory and identity indexes are built in one registry traversal. The model-to-identity mapping is created alongside them.
- P4 ownership is explicit: `ExtractionResult` owns extraction data; `DerivedViews` owns semantic results and no longer retains the extraction object. Validation and reporting receive `ExtractionResult` directly when they need source inventory or identity data. `FortiGateSourceResult` composes the three owners.
- Deferred service counts use normalized transport definitions directly and do not materialize service report rows. Multiple transports and generated groups continue to use the existing split contract.
- Benchmark samples did not justify forcing a callback-based single-pass extractor or replacing the generic object-graph cache estimator. Keep evidence capture and the generic estimator until equivalent desktop and WASM memory measurements establish a safe alternative.
- FortiGate preview responses expose source-reference metadata without `source_text`. The frontend keeps the uploaded `File` only in a `WeakMap`, shares one re-upload among concurrent expired detail requests, then retries with the restored digest. Workspace restore/save strips `source_text`; after a reload and expired session, the user must select the source file again. Other vendors retain their existing evidence contract.
- Threaded ASGI execution uses the standard async worker handoff. The regression test covers result and exception propagation, full analysis, and concurrent multipart uploads; it must run outside syscall-restricted sandboxes because worker-thread event-loop notification is denied there.

## Native C++ Extension

The required C++17 extension `fwmigrate.vendors.fortigate._fortigate_native` owns tokenization, stack parsing, and compact AST storage. The Python entry point returns lazy views over that storage. The caller owns the tree context and releases it after extraction, including on failure. Extracted results retain no native views. Extension loading fails explicitly when the native or WASM module is unavailable. See [FortiGate native C++ extension architecture](../fortigate_native.md) for layout, build manifest, and export contracts.
