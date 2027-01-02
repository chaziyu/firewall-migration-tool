# Palo Alto Stage B semantic analysis

Stage B consolidates the existing relationship, transformation, and validation logic. It does not add a new configuration simulator or resolver framework.

## Changes in this pass

### Semantic completion pass

- Missing device-group parents are distinct from valid roots. Cycles, conflicting parents, and descendants of an incomplete chain are marked incomplete; their ancestor lookup returns no partial chain.
- VSYS group lookup requires Panorama-owner evidence and no longer falls back to a globally unique group name. Typed device/VSYS membership and template-stack membership are indexed from `PANOSConfig.panorama.scopes`.
- An object reference inside an incomplete device-group assignment or hierarchy remains `AMBIGUOUS` with `INCOMPLETE_HIERARCHY`. Multiple visible typed/source-only candidates remain ambiguous with `OBJECT_PRECEDENCE_UNKNOWN`; the resolver does not choose a winner without an extracted precedence setting.
- Template-stack assignments retain device ownership and source-listed template order. This index does not calculate field-level inheritance or local override behavior.
- Unknown policy-target applicability invalidates that rule's effective position and all later positions for the same target. Unknown positions are represented as `None`, never substituted with source order. A NAT target found only in unparsed source evidence is also treated as unknown.
- Default security-rule candidates now use the documented priority order: local VSYS, descendant Device Group, ancestor Device Group, then Shared. Only the highest-precedence explicit candidate per default rule name contributes an order entry; duplicate candidates in one scope remain incomplete.
- Interface reference results now carry owner and target source record IDs when available.

- Device-group parents, ancestor chains, and descendant chains are built once and exposed as read-only mappings. Existing report output keeps its tuple-list shape.
- Device-group assignment lookup is precomputed by owner and name; ambiguous same-name groups without owner evidence stay unassigned.
- The reference index now merges typed objects and source-only evidence before resolution. A typed object and its own inventory record are deduplicated by `source_record_id`; a distinct source-only child candidate remains visible alongside a typed ancestor candidate, producing `AMBIGUOUS` when precedence is not evidenced.
- The index retains typed model references, so topology collectors no longer rescan typed collections to rematch each candidate.
- Security and NAT ordering share a per-scope rule index. Known security-rule targets filter out non-applicable device/VSYS rules; unsupported or incomplete target evidence stays in the order with `complete=False`.
- Policy-order completeness now treats a VSYS as standalone when no Device Group hierarchy is present, while an unassigned VSYS in a Panorama hierarchy remains incomplete.
- Incomplete device-group hierarchy chains expose no partial ancestor list, so cycles, missing parents, and conflicting declarations cannot be mistaken for complete inheritance.
- The dependency graph indexes all typed and source-only reference objects, uses source record IDs when available, and includes confirmed (`RESOLVED`) reference edges only. Where Used now traverses that graph for nested address groups and keeps the IP interval index for IP matching; its independent address-group graph was removed.
- Where Used indexes the canonical reference resolutions once per query and uses owner record identity plus resolved target record identity for policy and NAT source/destination references. Unresolved or ambiguous names are not promoted to confirmed matches; literal IP matching remains available.
- Transformation construction reads `PANOSConfig` directly. The unused `PANTransformationContext` and its duplicate owner-resolution index were removed.
- The main pipeline constructs relationship and transformation results explicitly. Validation receives both results and its rules read those results directly. The Stage C consumer pass removed `PANOSDerivedViews`, `build_derived_views()`, and the legacy validation adapter.
- Network-address review and incomplete extraction use structured `reason_code` values on canonical resolution results; validation no longer classifies findings by parsing diagnostic text.
- The web VPN Inspector now reads topology and reference results from `PANRelationshipResult` and crypto semantics from `PANTransformationResult`; the security-audit call retains a derived-view adapter until Stage C.
- VPN Inspector consumes canonical crypto-profile resolutions and transformed semantics. Route and NAT interface lookups use the canonical indexed model; zone and router bindings come from resolved topology edges. The nested proxy-ID contract treats unsupported XML shape as retained source-only evidence while preserving the enclosing typed tunnel.
- Multi-device VPN Inspector coverage keeps identically named tunnel, zone, and router objects separate by source device identity.

## Safety decisions and remaining work

- Effective object precedence remains conservative. The current extracted source does not provide enough evidence to choose ancestor-first or descendant-first in all Panorama cases, so multiple visible candidates remain ambiguous.
- Candidate precedence remains conservative. Source evidence does not establish a universal ancestor/descendant winner or field-level default-rule override, so those cases stay ambiguous or incomplete.
- Interface topology still has domain-specific ownership rules for imports, aggregates, subinterfaces, and VRFs. The common candidate rematch is removed, but the remaining ownership contracts need broader multi-device parity coverage.
- Where Used still handles translated NAT values, route literals, and interface literals directly because those searches are not ordinary object-reference edges.
- Panorama object-precedence settings are not extracted because a real configuration fixture confirming their XML path is not available. Object conflicts therefore remain `AMBIGUOUS`; no descendant-first default is assumed.
- Template assignment and listed priority are indexed, but field-level Template merge, stack override, and Firewall local-override semantics are not simulated. Ambiguous ownership remains unknown.
- Default-rule ordering uses documented scope priority, but field-by-field inherited values and built-in defaults are not synthesized.
- Multi-device topology has targeted coverage, but complete Template-to-device effective-topology parity has not been established.
- Reporting Renderer migration and Desktop/Local Web/Static Web runtime acceptance belong to Stage C and remain outstanding.

## Verification

- Palo Alto suite: 396 passed, 1 deselected. The deselected ASGI upload case hangs in this environment; it is not counted as passing.
- Ruff and `git diff --check`: passed.
- Reporting and schema-registry tests run as part of the 396 passing tests. Desktop, Local Web, and Static Web runtime acceptance and performance benchmarks were not run.

The hierarchy, assignment, target-position, and documented default-rule-ordering gaps have targeted coverage. Stage B is not fully accepted: object precedence setting extraction, field-level Default Rule merging, effective Template resolution, complete multi-device topology parity, and the ASGI upload runtime case remain unresolved. Cases without sufficient evidence stay ambiguous or incomplete.
