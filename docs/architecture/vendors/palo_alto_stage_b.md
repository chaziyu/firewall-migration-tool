# Palo Alto Stage B semantic analysis

Stage B consolidates the existing relationship, transformation, and validation logic. It does not add a new configuration simulator or resolver framework.

## Changes in this pass

- Device-group parents, ancestor chains, and descendant chains are built once and exposed as read-only mappings. Existing report output keeps its tuple-list shape.
- The reference index now merges typed objects and source-only evidence before resolution. A typed object and its own inventory record are deduplicated by `source_record_id`; a distinct source-only child candidate remains visible alongside a typed ancestor candidate, producing `AMBIGUOUS` when precedence is not evidenced.
- Security and NAT ordering share a per-scope rule index, avoiding repeated scans of the full rule lists for each target scope.
- Transformation construction reads `PANOSConfig` directly. The unused `PANTransformationContext` and its duplicate owner-resolution index were removed.
- The main pipeline constructs relationship and transformation results explicitly. Validation receives both results and its rules read those results directly. A legacy `validate_panos_config(config, derived)` adapter remains for Stage C consumer migration.

## Safety decisions and remaining work

- Effective object precedence remains conservative. The current extracted source does not provide enough evidence to choose ancestor-first or descendant-first in all Panorama cases, so multiple visible candidates remain ambiguous.
- Device-group assignment fallback, dependency-node identity refinement, and consolidation of Where Used group traversal remain open.
- Policy ordering is indexed by scope, but rule-target filtering, default-rule override selection, and completeness evidence still need their Stage B acceptance review.
- Interface topology still performs domain-specific candidate matching. Moving it to canonical indexed model identities needs separate semantic parity coverage.
- VPN Inspector and other reporting consumers have not all moved from `PANOSDerivedViews` to `PANTransformationResult` / `PANRelationshipResult`. The legacy derived snapshot remains during that migration.

## Verification

- Palo Alto suite: 314 passed, 1 known VPN malformed-proxy case deselected.
- Ruff and `git diff --check`: passed.
- Full reporting tests remain excluded because this checkout cannot import `fwmigrate.web`; legacy schema-registry tests also target removed flat config attributes.

These changes advance PA6 through PA9, but Stage B is not complete until the remaining semantic consumers and Panorama precedence contracts are migrated and verified.
