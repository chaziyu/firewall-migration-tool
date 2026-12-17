# Desktop Build and Release

## Local builds

Run `Build Desktop App.bat [fast|production|release]` from the repository root. The script delegates to `scripts/build/desktop.ps1`; consult that script for mode behavior. The hybrid build compiles selected hotspots with Nuitka, packages the backend with PyInstaller, builds the native WebView2 launcher and creates an Inno Setup installer.

Local builds do not require the GitHub update-manifest signing key. See [desktop architecture](../architecture/desktop.md) for runtime design.

## Optional private CTC installer

First create the approved non-secret shared provider.json described in [deployment](README.md#ai-chat-providers). Run `Build Desktop App.bat fast --private-ctc` (or use production mode). The private installer is written to `installer/ctc-private/FirewallMigrationTool-CTC-Private-Setup-<version>.exe`, separate from normal release artifacts. The build validates and stages only the permitted provider metadata; credentials are not included. Private packaging is refused in CI and acceptance builds. Distribute only through approved internal channels; never publish this installer to GitHub.

The private installer is per-user and seeds the current user's provider.json only when it does not already exist. Existing provider settings and DPAPI credentials survive upgrades; engineers enter their own authorized token in AI Chat. Run setup under the intended Windows account. Normal public installer builds never include this metadata, and the standard release publishing command continues to use the ordinary installer path. The internal endpoint is extractable from a private installer; this is not secret encryption.

## Publish a release

When explicitly requested:

1. Bump `project.version` in `pyproject.toml` (patch unless specified) and verify the version tag does not already exist locally or remotely.
2. Commit and push main; verify clean local HEAD equals origin/main.
3. Set `UPDATE_MANIFEST_PRIVATE_KEY_PATH` or the supported signing configuration. Keep keys outside the repository and build caches. Stop if the required key is missing.
4. Run `Publish Desktop Release.bat` for the cached production build, desktop smoke acceptance, signed SHA256SUMS.txt and GitHub release publication.
5. Verify installer, manifest and signature in the resulting release. Never bypass signing or acceptance gates.

Optional Authenticode settings: `FWMIGRATE_SIGNING_CERT_PATH` and `FWMIGRATE_SIGNING_CERT_PASSWORD`. Use the manual [Desktop Release workflow](../../.github/workflows/release-desktop.yml) as the cloud fallback.

## Acceptance

Use [testing](../development/testing.md) and existing packaged-runtime acceptance scripts. Reassess open items from [historical desktop performance and reliability](../archive/desktop_performance.md), including cold/warm measurements, update recovery, installer paths and packaged WebView2 behavior. Do not treat previous smoke results as current full-runtime verification.
