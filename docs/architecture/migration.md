# Migration Pipeline Overview

1. **Source Analysis**: `Vendor Source -> Parser / Adapter -> Immutable VendorConfig -> Relationships / Transforms -> DerivedViews -> Validation`.
2. **Design Preparation (`application/migration/design.py`)**: Enforces complete source collection when required and computes pair-specific requirements, candidate decisions, and deterministic draft digests.
3. **Review & Recommendations (`application/migration/review.py`, `recommendations.py`)**: Exposes unresolved interface/zone/setting decisions and backend-authoritative suggested defaults.
4. **Approval & Integrity (`application/migration/approval.py`, `artifact_integrity.py`)**: Records approved decision sets bound to source, target, evidence, and SHA-256 structural envelopes (`verify_envelope`, `verify_artifact_payload`).
5. **Artifact Execution (`application/migration/artifacts.py`, `execution.py`)**: Renders pair-specific offline configurations (`.set`, `.conf`, `.cfg`, `.json`, `.clish`, `.sh`) and `.zip` bundles without mutating source `VendorConfig` or introducing a vendor-neutral intermediate representation.

## Unified workspace review and export

- The backend pair registry determines which locally implemented adapters are exposed; unsupported sources remain inspectable.
- Proposed mappings are incorporated into the actual prepared draft before approval. Changing mapping inputs invalidates that review; validating changes does not generate artifacts. The engineer must explicitly approve the prepared candidate, including when no mapping fields are required.
- Native target upload is exposed across all registered pairs with local adapters. The ten specialized evidence contracts explicitly require context/version/mode and user-declared complete families where applicable; completeness is never inferred from upload. Management/FMC comparisons require native JSON and explicit Management server/domain or FMC domain UUID. Pair-owned validation is authoritative.
- Included item counts distinguish reused items; partial artifacts carry a filename suffix. Manual items preserve blocking reasons and dependencies where supplied by the planner, and the UI can export an actionable CSV. Candidate generation is not device validation or deployment.
- Selective category approval uses signed pair-specific selection/dependency closure for twelve pairs. Legacy ASA → FortiGate/PAN-OS retain full-candidate exports. Selective output is always labeled partial and not a complete firewall replacement. Mapping proposal JSON imports only current interface/zone-related fields, never credentials, snapshots or approvals; imports require fresh preparation. The separate review sidecar ZIP includes manifest, HTML report, manual tasks, reusable mappings and activation guidance while preserving vendor-native signed bundles byte-for-byte. Device validation remains manual.
