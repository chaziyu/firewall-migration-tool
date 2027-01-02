# Palo Alto Stage B semantic analysis

Stage B consolidates the existing relationship, transformation, and validation logic. It does not add a new configuration simulator or resolver framework.

## Changes in this pass

- Device-group parents, ancestor chains, and descendant chains are built once and exposed as read-only mappings. Existing report output keeps its tuple-list shape.
- Device-group assignment lookup is precomputed by owner and name; ambiguous same-name groups without owner evidence stay unassigned.
- The reference index now merges typed objects and source-only evidence before resolution. A typed object and its own inventory record are deduplicated by `source_record_id`; a distinct source-only child candidate remains visible alongside a typed ancestor candidate, producing `AMBIGUOUS` when precedence is not evidenced.
- The index retains typed model references, so topology collectors no longer rescan typed collections to rematch each candidate.
- Security and NAT ordering share a per-scope rule index. Known security-rule targets filter out non-applicable device/VSYS rules; unsupported or incomplete target evidence stays in the order with `complete=False`. Duplicate inherited defaults remain source-ordered and incomplete when override precedence is not evidenced.
- Policy-order completeness now treats a VSYS as standalone when no Device Group hierarchy is present, while an unassigned VSYS in a Panorama hierarchy remains incomplete.
- Incomplete device-group hierarchy chains now expose no partial ancestor list, so cycles, missing parents, and conflicting declarations cannot be mistaken for complete inheritance.
- The dependency graph indexes all typed and source-only reference objects, uses source record IDs when available, and includes confirmed (`RESOLVED`) reference edges only. Where Used now traverses that graph for nested address groups and keeps the IP interval index for IP matching; its independent address-group graph was removed.
- Where Used indexes the canonical reference resolutions once per query and uses owner record identity plus resolved target record identity for policy and NAT source/destination references. Unresolved or ambiguous names are not promoted to confirmed matches; literal IP matching remains available.
- Transformation construction reads `PANOSConfig` directly. The unused `PANTransformationContext` and its duplicate owner-resolution index were removed.
- The main pipeline constructs relationship and transformation results explicitly. Validation receives both results and its rules read those results directly. A legacy `validate_panos_config(config, derived)` adapter remains for Stage C consumer migration.
- Network-address review and incomplete extraction use structured `reason_code` values on canonical resolution results; validation no longer classifies findings by parsing diagnostic text.
- The web VPN Inspector now reads topology and reference results from `PANRelationshipResult` and crypto semantics from `PANTransformationResult`; the security-audit call retains a derived-view adapter until Stage C.
- VPN Inspector consumes canonical crypto-profile resolutions and transformed semantics. Route and NAT interface lookups use the canonical indexed model; zone and router bindings come from resolved topology edges. The nested proxy-ID contract treats unsupported XML shape as retained source-only evidence while preserving the enclosing typed tunnel.
- Multi-device VPN Inspector coverage keeps identically named tunnel, zone, and router objects separate by source device identity.

## Safety decisions and remaining work

- Effective object precedence remains conservative. The current extracted source does not provide enough evidence to choose ancestor-first or descendant-first in all Panorama cases, so multiple visible candidates remain ambiguous.
- Candidate precedence remains conservative. Source evidence does not establish a universal ancestor/descendant winner or field-level default-rule override, so those cases stay ambiguous or incomplete.
- Interface topology still has domain-specific ownership rules for imports, aggregates, subinterfaces, and VRFs. The common candidate rematch is removed, but the remaining ownership contracts need broader multi-device parity coverage.
- Where Used still handles translated NAT values, route literals, and interface literals directly because those searches are not ordinary object-reference edges.
- VPN Inspector and other reporting consumers have not all moved from `PANOSDerivedViews` to `PANTransformationResult` / `PANRelationshipResult`. The legacy derived snapshot remains during that migration.

## Verification

- Palo Alto suite: 326 passed. Reporting and legacy schema-registry modules were excluded because this checkout cannot import `fwmigrate.web` and those schema tests still target removed flat config attributes.
- Ruff and `git diff --check`: passed.
- Full reporting tests remain excluded because this checkout cannot import `fwmigrate.web`; legacy schema-registry tests also target removed flat config attributes.

These changes advance PA6 through PA9, but Stage B is not complete until the remaining semantic consumers and Panorama precedence contracts are migrated and verified.
