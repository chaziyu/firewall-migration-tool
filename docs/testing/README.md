# Testing Guide

- **Architecture suites (`tests/architecture/`)**: Enforce layer import boundaries, application service isolation, semantic/presentation separation, pair isolation, and canonical module ownership.
- **Backend suites (`tests/`)**: Cover extraction, derived views, validation, collection, conversion pairs, application session/cache isolation, TSF, sanitization, Excel/web reports, and Flask/CLI routes.
- **Frontend suites (`src/frontend/tests/`)**: Node test runner (`node --test tests/*.test.mjs`) validating UI components, design tokens, desktop IPC wrappers, workspace memory lifecycle, and all 14 unified migration pair workflows (`unifiedMigrationWorkflow.test.mjs`).
- **Acceptance & packaging checks**: CI runs both `FWMIGRATE_NATIVE_MODE=required` and `FWMIGRATE_NATIVE_MODE=off`, plus `scripts/acceptance/docker_image_smoke.py` and desktop acceptance gates (`scripts/acceptance/run_native_manifest_acceptance.py`).
