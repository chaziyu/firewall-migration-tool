# Cisco ASA offline conversion implementation plan

Scope covers Cisco ASA → FortiGate 7.4.6 and Cisco ASA → Palo Alto PAN-OS 11.1. Use the working tree on `refactor/fortigate-panos-offline-conversion` at `87876e0` including the uncommitted PAN-OS and Check Point work. The commit alone lacks three reference implementations. Preserve all existing edits.

The intended breaking change is one source-only workflow for all six pairs. Prepare a deterministic review, approve an explicit selection through Generate, then export the verified artifact. Retire the ASA full-candidate API, target snapshots and deployable output. Keep offline mappings, vendor-native command syntax, source analysis, safety proofs and manual review evidence. No new dependencies, database, live deployment or change to source file formats.

## Phase 1: Freeze behavior and trace consumers

- **Objective** — Establish a reproducible baseline before structural changes. Read the baseline and migration guides. Use CodeGraph first. Record existing tracked and untracked work.
- **Current flow** — Each ASA route caches the result of `run_migration_pipeline → convert`. Review includes the plan, reports and command arrays. Preview, commands and bundle can be requested with source and options alone. There is no ASA standalone approve/build route to migrate.
- **Reference behavior** — Trace `MigrationDesignService.prepare_offline_design` and `MigrationExecutionService.generate_offline_design` for FortiGate → PAN-OS. Use PAN-OS → FortiGate’s `prepare_design` and `generate_design` for the pair API. Use both Check Point adapters’ shared `prepare`, `generate`, `verify` and `register_checkpoint_routes` for two-destination isolation. Reuse proven infrastructure. Keep ASA plan models separate.
- **Baseline** — Use synthetic single- and multi-context fixtures. Record cold/warm analysis, prepare and generation time, peak memory, response bytes, planner/render counts, item identities, ordered commands, decision codes, dependencies and SHA-256 per target. Include a large object fixture and a mixed ACL/NAT/VPN fixture.
- **Validation** — Run existing ASA suites, CLI sanitization, collected-source parity and frontend migration tests. Save expected output outside tracked source. Track existing failures separately. Do not use customer backups or appliances.

Files to inspect

- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/docs/architecture/migration.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/docs/baselines/backend_refactor.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/docs/architecture/session_cache.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/application/migration/design.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/application/migration/execution.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/web_api/migration.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/web_api/palo_alto_to_fortigate.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/web_support/checkpoint_migration.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/palo_alto_to_fortigate/application/workflow.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/checkpoint_offline.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/checkpoint_to_fortigate/application/workflow.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/checkpoint_to_palo_alto/application/workflow.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/application/workflow.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/converter.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/application/workflow.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/converter.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/cisco_asa_to_fortigate/test_foundation.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/cisco_asa_to_palo_alto/test_palo_alto_pair.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/test_asa_regressions.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/web/test_cisco_asa_snapshot_parity.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/cli/test_cli_sanitization.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/tests/features/migration/migrationPairWorkflow.test.mjs`

## Phase 2: Separate offline intent from destination evidence

- **Prerequisite** — Freeze Phase 1 outputs. First isolate equivalent source-only behavior, then delete the old entry points with their callers in Phases 5–7.
- **Existing code** — In both `plan_migration` functions and `CiscoASAToFortiGatePlanner.plan` / `CiscoASAToPaloAltoPlanner.plan`, stop loading target snapshots, registering existing target objects and comparing items. Replace permissive target kwargs with explicit planner inputs. Retain validated target intent in `ASAFGMigrationOptions` and `ASAPAMigrationOptions`.
- **Move before deleting** — Split source-only checks out of `verify_target_requirements`. Preserve FortiOS version, VDOM, operating and Central NAT constraints and PAN-OS standalone, version, VSYS and virtual-router constraints. Preserve interface authorization, timezone, egress and security overrides where supported. Never treat a missing snapshot or user flag as verified hardware.
- **FortiGate** — Extract deterministic policy and central-SNAT numbering from `validate_target_rule_ordering` into the existing ordering module. Preserve independent counters and original ordering including gaps. Remove insertion anchors and existing-rule comparison only after parity tests.
- **Both** — Keep `DeterministicNamingRegistry.allocate` / `allocate_inline`, source collision handling, reserved-name checks and capability tables. Remove `register_existing_target_object`, target fingerprints and destination-only options after checking producers. Keep real CONFIGURE actions and source conflicts. Do not turn unverified source-only candidates into verified output.
- **Validation** — Compare ordered IDs, mappings, warnings and unverified status against the no-target baseline. Check invalid VDOM, unsupported PAN-OS mode, name collisions, interface restrictions and missing NAT prerequisites. Retain unrelated target capability tests.

Files involved

- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/converter.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/options.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/models.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/planning/naming.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/target/requirements.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/target/comparison.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/target/snapshot.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/target/capabilities.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/converter.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/options.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/models.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/planning/naming.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/target/requirements.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/target/comparison.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/target/snapshot.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/target/capabilities.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/target/reference_index.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/target/rule_order.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/validation/ordering.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/cisco_asa_to_fortigate/test_foundation.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/cisco_asa_to_palo_alto/test_palo_alto_pair.py`

## Phase 3: Add early planning scopes without weakening ASA semantics

- **Prerequisite** — Use Phase 2 offline constraints. Accept only `full` (default), `addresses`, `services` and `objects` in both planners. Keep planning scope separate from the later review category selection.
- **Source context** — In both `resolve_source_scope` functions preserve single/multiple context detection, explicit selection, allocation checks, transparent-mode guards, missing subconfig evidence and provenance. Offer available contexts when selection is required. Do not infer a context from object names. Share identical checks only after tests establish equivalence.
- **Early branch** — After context validation and deterministic naming, call FortiGate `plan_network_objects_and_groups` and/or `plan_services_and_groups`, or PAN-OS `plan_objects` and/or `plan_services`. Include nested groups, inline members and required generated objects. Preserve namespace conflicts across families. Block context-dependent or interface-derived objects whose prerequisites cannot be proven in isolation.
- **Skip** — Avoid constructing unrelated scoped collections, topology, schedules, routes, full ACL/NAT/VPN indexes, reconciliation and full coverage in isolated scopes. Keep necessary global integrity checks. Never label out-of-scope records as converted or failed.
- **Full branch** — Preserve current target-specific planning order. FortiGate retains `reconcile_policies_with_nat_and_vpn`, Central NAT, VIP, PAT ownership and egress proofs. PAN-OS retains `plan_policies_with_nat_reconciliation`, translation indexes, pre/post-NAT zones and unknown-order handling. Both retain ACL precedence, NAT sections, source-port limits, inactive rules and crypto ACL exclusions.
- **Validation** — Use call counters to prove unrelated planners never run. Compare eligible scoped keys, names, settings and group dependencies with full planning. Cover cycles, missing members, duplicate names across contexts, service-only contexts, disabled entries, overlap and incomplete collection. Reject unknown scopes.

Files involved, including semantic paths to preserve

- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/converter.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/planning/source_scope.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/planning/objects.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/planning/services.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/planning/topology.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/planning/nat.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/planning/policies.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/planning/vpn.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/converter.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/planning/source_scope.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/planning/objects.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/planning/services.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/planning/topology.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/planning/nat.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/planning/policies.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/planning/vpn.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/planning/reconciliation.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/cisco_asa_to_fortigate/test_objects_and_policies.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/cisco_asa_to_fortigate/test_nat.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/cisco_asa_to_fortigate/test_vpn.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/cisco_asa_to_palo_alto/test_packet_equivalence.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/test_asa_match_constraints.py`

## Phase 4: Build compact drafts and validate selective generation

- **Prerequisite** — Both scopes and full plans pass Phase 3. Add one ASA-specific helper in `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/asa_offline.py` for shared draft identity, selection and artifact verification. Keep typed options, pair planners, validators and writers in their existing packages. Do not import Check Point vendor logic.
- **Preparation** — Replace `build_review` with pair-owned `prepare_design`. Plan once against immutable analysis. Run `resolve_safety_fixed_point`, schema and reference checks, plus FortiGate `validate_ordering` or PAN-OS `validate_references_and_ordering`. Preserve fatal validation failures as generation blockers. Keep the raw plan and resolved options server-side. Never render command text, build ZIP/Excel or calculate duplicate reports here.
- **Draft** — Return one `draft` with pair, source digest, selected context, planning scope, original/resolved input identity, decisions, findings and configuration rows. Map `PlannedItem.item_id` to the stable row key. Include source identity, family, target, disposition, reasons and dependency keys. Separate offline warnings from blocking reasons. Use existing `compute_plan_digest` and canonical serialization to bind the exact validated plan and review inputs. Exclude timestamps and session randomness from deterministic identity.
- **Selection** — Add `generate_design`. Verify the server-owned draft against the original inputs, pair, source and supplied digest. Reject empty, repeated, unknown, blocked or incomplete selections. Validate ordinary references and `semantic_dependencies` independently. Existing `topological_order_items` handles structural order only. Reject missing/self/cyclic structural edges. Preserve semantic blocking and include required predecessors or atomic fragments together. Never blindly treat semantic cycles as structural edges or silently add unreviewed rules.
- **Rendering** — Pass the validated selection to `render_fortigate_cli` or `render_pan_set`. Retain full-plan blockers, original IDs and order when projecting the selection. Revalidate selected output for missing references and order. Never replan a narrowed ACL or NAT rulebase to erase an earlier blocker. Prohibit executable secret placeholders. Keep manual VPN evidence visible.
- **Artifact** — Emit one offline command sequence and one report. Bind pair, source, scope, approved selection, digest, command count, exact UTF-8 bytes, expiry and offline status in a signed artifact. Reuse the Check Point signing pattern with ASA-specific identity. `verify_envelope` alone checks only the JSON shape. Preserve native line endings. Reuse verified bytes in preview, download and package. Scope-limited or partially selected exports must say partial. A blocked or empty plan offers review/report only.
- **Validation** — Test changed mappings, stale digests, cross-pair use, selection tampering, cycles, missing dependencies, omitted predecessors, split policy/NAT groups, command or report tampering, expiry and source mismatches. Assert zero preparation renders and one generation render. Compare full commands byte for byte, documenting only intentional legacy header changes.

Files involved

- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/application/workflow.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/models.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/design/deterministic.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/design/dependencies.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/design/safety_validation.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/validation/schema.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/validation/references.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/reporting/migration_report.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/application/workflow.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/models.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/design/deterministic.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/design/dependencies.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/design/safety_validation.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/validation/schema.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/validation/references.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/reporting/migration_report.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/validation/ordering.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/rendering/cli_writer.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/reporting/coverage.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/reporting/decisions.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/rendering/set_writer.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/application/migration/artifact_integrity.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/checkpoint_offline.py`
- New parameterized tests in `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/conversion/test_asa_offline.py`.
## Phase 5: Replace both web APIs and isolate cached drafts

- **Prerequisite** — Use Phase 4 preparation and generation. Replace both route-local `handle` and `build_candidate` functions. Keep `register_cisco_asa_to_fortigate_routes` and `register_cisco_asa_to_palo_alto_routes` as thin registrations. Add `register_asa_routes` in `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/web_support/asa_migration.py` following the Check Point transport pattern. Preserve lazy imports.
- **Contract** — Under `/api/migration/cisco_asa_to_fortigate` and `/api/migration/cisco_asa_to_palo_alto`, remove POST `/review`. Add POST `/design/prepare` for authorized source evidence or digest, options and planning scope. Return source digest and draft. POST `/design/generate` takes the same inputs plus `draft_digest` and `selected_groups`. Return the artifact and compact counts. No standalone approval, build, requirements or compatibility aliases.
- **Downloads** — Retain POST `/command-preview`, `/commands` and `/bundle` with a new artifact-only export contract requiring source identity. Verify signature, expiry, pair, source, count and digest before returning any bytes. Build source inventory Excel only on bundle request. Reject old options-only requests, target fields, supplied plans, commands and approval documents. Return sanitized errors, never raw exception text.
- **Cache** — Use `analyze_request_source`, `_require_complete_collection` and `cached_migration_review`. Include the server-selected pair in cache inputs because a shared builder has one module name. Bind session, evidence, source, scope, options and mapping values. Selection changes may reuse the plan. On eviction rebuild and compare the digest. Never mutate or serialize private plan fields.
- **Validation** — Add `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/web/test_web_asa_offline.py` for both targets. Expect 404 for retired routes, 400 for malformed preparation, 409 for stale generation or invalid artifact. Check same-session cross-target collisions with identical options, warm hits, eviction, session reset, wrong source, direct download without generation and tampered bundles. Preserve readable partial collection evidence and block unsafe conversion. Test upload and authorized collected-source parity.

Files involved

- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/web_api/cisco_asa_to_fortigate.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/web_api/cisco_asa_to_palo_alto.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/web_support/request_source.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/web_support/checkpoint_migration.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/web.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/web/test_cisco_asa_snapshot_parity.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/web/test_web_live_collection.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/web/test_web_migration_pairs.py`

## Phase 6: Move both clients to Source → Scope → Review → Generate

- **Prerequisite** — Run the repository Modern Web Guidance workflow with generic queries and telemetry disabled before client changes. Read the frontend architecture and style guide. Reuse the existing conversion UI and session invalidation rules.
- **New client** — Add `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/ciscoAsa/adapter.ts` and `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/ciscoAsa/migrationApi.ts` for both destinations. Use the Check Point adapter factory pattern with distinct pair IDs and target-specific options. Replace `createAsaReviewAdapter`, `normalizeAsaPlanItems`, `extractAsaMatchFields` and the cross-imported legacy review types. Remove the two old API modules and adapter wrappers after registry migration. Retain the useful `buildAsaPairOptions` mapping serialization in the new adapter.
- **Mapping decisions** — Preserve context choices, original interface identifiers, dotted subinterface names, target interfaces, zones, VDOM, VSYS and virtual router. Return editable suggestions in the prepared draft, with explicit user values taking precedence. Never auto-confirm secrets, target verification, timezone or security overrides. Present server dispositions directly. Keep technical reasons and dependencies in planned and final CSV.
- **Shared workflow** — Replace four-pair allowlists and the ASA exclusion in `supportsSelectiveConversion`, `previewReviewItems`, `prepareUnifiedMigration`, `useMigrationWorkflow` and `UnifiedMigrationWorkflow` with one authoritative capability check. All six registered adapters should support the same scope selector. Preserve explicit review, change-scope reset and unchanged-result reuse. Revalidate edits before generation. Submit the original prepared inputs and reviewed closure once. Mark category and scoped exports partial. Do not expose a native download for zero executable items.
- **Static Web** — Add both ASA identifiers to `PAIR_NAMES`. Verify `route_identity`, retained artifact projection, paging and restoration for the new routes. Download closures capture only the opaque reference when present. Preserve storage limits, session reset, memory guards, desktop transfer and browser-local processing. Never persist source or commands for recovery.
- **Validation** — Test both target selections from synthetic ASA upload, context choice, mapping edits, dependency expansion, status filters, CSV, revalidation, Edit settings → View results, expiry, native files and ZIP. Assert one prepare and one generate for unchanged inputs, zero recommendations or legacy review calls and one new prepare on edit. Run Chromium against local Flask and the generated static build separately.

Files involved

- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/docs/architecture/frontend.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/STYLE_GUIDE.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/.agents/skills/modern-web-guidance/SKILL.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/adapters/registry.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/adapters/contracts.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/adapters/normalization.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/adapters/vendorSuggestions.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/ciscoAsaToFortigate/adapter.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/ciscoAsaToFortigate/migrationApi.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/ciscoAsaToPaloAlto/adapter.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/ciscoAsaToPaloAlto/migrationApi.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/checkpoint/adapter.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/checkpoint/migrationApi.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/hooks/useMigrationWorkflow.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/hooks/useMigrationMappings.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/features/migration/UnifiedMigrationWorkflow.tsx`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/src/api/client.ts`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/browser-runtime/migration_transport.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/browser-runtime/wsgi_adapter.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/browser-runtime/test_migration_transport.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/browser-runtime/test_wsgi_adapter.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/browser-runtime/smoke.cjs`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/tests/features/migration/migrationPairWorkflow.test.mjs`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/tests/features/migration/migrationWorkflowFixtures.mjs`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/tests/features/migration/migrationWorkflowContracts.test.mjs`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/tests/features/migration/migrationWorkbook.test.mjs`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/tests/features/migration/migrationReviewExports.test.mjs`

## Phase 7: Migrate CLI consumers and delete superseded code

- **Prerequisite** — Both clients and native exports pass Phases 4–6. Complete the cutover in the same change. Do not leave a second production path or compatibility wrappers.
- **CLI** — Migrate both `run_cli` functions to the same prepare/validate/render path. Keep supported format checks, sanitized ASA input, `--zone-map` YAML and output directory behavior. Use the canonical source digest utility. Follow the completed pairs’ CLI convention of exporting all eligible rows with dependency checks. No automatic web approval or deployment.
- **Output decision** — Standardize native names on `fortigate_config.conf` and `palo_alto_config.set` with partial suffixes where appropriate. Retain `migration_report.json` for CLI and source inventory Excel for web bundles. Consolidate safe mapping, decision, coverage, validation and requirement evidence into the report before removing duplicate JSON files. Eliminate deployable variants, deployment manifests and decision transfer. Document this intentional filename and bundle change.
- **Backend retirement** — Remove `convert`, `run_migration_pipeline`, `build_review`, `build_bundle_files`, `ASAFGConversionResult`, `ASAPAConversionResult`, dual-mode writers, `evaluate_deployment_readiness` and obsolete exports. Keep the planner registry entry points and typed plans. After moving Phase 2 logic, remove snapshot/comparison modules, unused FortiGate target reference and insertion code, REUSE-only paths and dead model fields. Retain real validators and dependency propagation. Update direct imports, packaging and tests together.
- **Last consumer cleanup** — Remove ASA deployment and snapshot claims from `_BUILTIN_WORKFLOWS`. Set both ASA destination-aware flags false. Trace `migrate`, `MigrationExecutionService.run_cli_pair`, both Check Point callbacks and registered external consumers before removing `--target-config` and `target_config_path`. Do not delete other pairs’ supported options or change unrelated registry metadata.
- **Shared web cleanup** — Preserve GET `/api/migration/pairs`. After moving needed suggestions into preparation, remove `fetchBackendRecommendations` and the old POST `/api/migration/recommendations` when unused. Audit `/api/migration/selection/expand`, `/api/migration/status`, destination arguments to `cached_migration_review`, and client target-source forwarding separately. Remove only proven orphans. Do not delete unrelated source-intake support. External consumers cannot be established by repository search alone. List breaking contracts in the migration guide.
- **Validation** — Check CLI and browser output parity, rejected target inputs, invalid YAML, help text, public imports, native fallback, six-pair metadata and module boundaries. Search production sources, frontend fixtures, scripts, packaging, docs and tests for every retired symbol and route. Preserve historical evidence and negative tests.

Files involved in addition to Phases 2–6

- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/__init__.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/application/__init__.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/application/cli.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/target/__init__.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/reporting/__init__.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/__init__.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/application/__init__.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/application/cli.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/target/__init__.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/reporting/__init__.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/main.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/application/migration/execution.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/application/migration/recommendations.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/application/source/intake.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/web_api/migration_pairs.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/builtin.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/workflow_registry.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/checkpoint_to_fortigate/application/cli.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/checkpoint_to_palo_alto/application/cli.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/cli/test_cli_sanitization.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/application/test_migration_recommendations.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/architecture/test_dependencies.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/architecture/test_conversion_boundaries.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/architecture/test_application_boundaries.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/infrastructure/test_native_runtime.py`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/tests/infrastructure/test_native_common_exts.py`

## Phase 8: Prove parity and publish the migration notes locally

- **Prerequisite** — No legacy ASA workflow remains reachable. Update both pair READMEs, migration architecture and browser transport guidance. Replace the four-selective-pair and ASA review-only statements. Document request fields, removed routes, CLI and bundle changes, unverified destination assumptions and rollback to the previous release for legacy consumers.
- **Backend** — Use `.venv\Scripts\python.exe` for the two ASA test directories, top-level ASA regression and match-constraint tests, new offline tests, web, CLI, architecture, native and browser transport checks. Run compileall, Ruff, `scripts.audits.audit_backend_structure` and `scripts.audits.audit_documentation`. Run native/fallback parity where touched.
- **Frontend and runtime** — Run `npm test`, `npm run lint` and `npm run build` in the frontend. Run the documented browser gate with synthetic inputs, inspect build and runtime results separately, and record physical iOS or desktop checks that could not run. Do not weaken deployment gates.
- **Acceptance** — Exercise all four scopes on each ASA destination. Repeat the four existing pair workflows. Verify cold, warm, eviction and changed-input runs. Compare Phase 1 command bytes, counts, order, blocked reasons, report coverage, response sizes, timings and memory under equivalent conditions. Require an explanation and regression case for each difference. No speed claim without measurements.
- **Final gate** — Run `Run Local CI.bat --scope full`, inspect the generated report, run `git diff --check` and review the final diff against the initial working tree. Report passed, failed and unexecuted checks separately. Do not commit, push, merge, publish or contact devices.

Files and validation entry points

- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_fortigate/README.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/cisco_asa_to_palo_alto/README.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/fwmigrate/conversion/README.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/docs/architecture/migration.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/docs/development/testing.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/browser-runtime/README.md`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/src/frontend/package.json`
- `C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/Run Local CI.bat`
