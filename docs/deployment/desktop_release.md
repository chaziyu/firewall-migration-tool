# Desktop Build and Release

## Local builds

Run `Build Desktop App.bat [fast|production|release]` from the repository root. The script delegates to `scripts/build/desktop.ps1`; consult that script for mode behavior. The hybrid build compiles selected hotspots with Nuitka, packages the backend with PyInstaller, builds the native WebView2 launcher and creates an Inno Setup installer.

Local builds do not require the GitHub update-manifest signing key. See [desktop architecture](../architecture/desktop.md) for runtime design.

## Internal AI provisioning

Distribute the standard generic installer only. Department users import the approved JSON through AI Chat after installation (see [AI Chat providers](README.md#ai-chat-providers)). No corporate endpoint or token is bundled. Existing encrypted user settings remain outside the installation directory across updates.

## Publish a release

When explicitly requested:

1. Bump `project.version` in `pyproject.toml` (patch unless specified) and verify the version tag does not already exist locally or remotely.
2. Commit and push main; verify clean local HEAD equals origin/main.
3. Set `UPDATE_MANIFEST_PRIVATE_KEY_PATH` or the supported signing configuration. Keep keys outside the repository and build caches. Stop if the required key is missing.
4. Run `Publish Desktop Release.bat` for the cached production build, desktop smoke acceptance, signed SHA256SUMS.txt and GitHub release publication.
5. Verify installer, manifest and signature in the resulting release. Never bypass signing or acceptance gates.

Optional Authenticode settings: `FWMIGRATE_SIGNING_CERT_PATH` and `FWMIGRATE_SIGNING_CERT_PASSWORD`. Use the manual [Desktop and Static Web Release workflow](../../.github/workflows/release-desktop.yml) to build both artifacts from the same commit and publish them together. The web ZIP has a separate SHA256SUMS-Web.txt; the signed desktop updater manifest remains unchanged.

## Acceptance

Use [testing](../development/testing.md) and existing packaged-runtime acceptance scripts. Reassess open items from [historical desktop performance and reliability](../archive/desktop_performance.md), including cold/warm measurements, update recovery, installer paths and packaged WebView2 behavior. Do not treat previous smoke results as current full-runtime verification.

The sidebar defers automatic update metadata checks for four seconds after mount. A transient network failure receives one retry after three seconds; background failures do not show raw errors or replace the last successful status. Manual checks run immediately (or join an active check), cancel pending retries and show concise failure messages. Failed checks are not cached. Python network failure diagnostics remain local; native release verification and explicit download/install approval are unchanged.
