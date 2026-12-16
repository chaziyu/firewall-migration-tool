# Migration Pipeline Overview

1. **Source Analysis**: `Vendor Source -> Parser / Adapter -> Immutable VendorConfig -> Relationships / Transforms -> DerivedViews -> Validation`.
2. **Design Preparation (`application/migration/design.py`)**: Enforces complete source collection when required and computes pair-specific requirements, candidate decisions, and deterministic draft digests.
3. **Review & Recommendations (`application/migration/review.py`, `recommendations.py`)**: Exposes unresolved interface/zone/setting decisions and backend-authoritative suggested defaults.
4. **Approval & Integrity (`application/migration/approval.py`, `artifact_integrity.py`)**: Records approved decision sets bound to source, target, evidence, and SHA-256 structural envelopes (`verify_envelope`, `verify_artifact_payload`).
5. **Artifact Execution (`application/migration/artifacts.py`, `execution.py`)**: Renders pair-specific offline configurations (`.set`, `.conf`, `.cfg`, `.json`, `.clish`, `.sh`) and `.zip` bundles without mutating source `VendorConfig` or introducing a vendor-neutral intermediate representation.
