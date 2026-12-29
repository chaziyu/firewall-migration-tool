# Desktop Build and Release

## Local builds

Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/build/desktop.ps1 -Mode production` from the repository root. Other supported modes are `fast` and `release`. The hybrid build compiles selected hotspots with Nuitka, packages the backend with PyInstaller, builds the native WebView2 launcher and creates an Inno Setup installer.

Local builds do not require the GitHub update-manifest signing key. See [desktop architecture](../architecture/desktop.md) for runtime design.

## Internal AI provisioning

Distribute the standard generic installer only. Department users import the approved JSON through AI Chat after installation (see [AI Chat providers](README.md#ai-chat-providers)). No corporate endpoint or token is bundled. Existing encrypted user settings remain outside the installation directory across updates.

## Publish a release

The authoritative version is `project.version` in `pyproject.toml`. During prototype development, releases are published locally only. GitHub Actions validates the repository and deploys Pages; a version bump does not trigger installer or static ZIP publication.

### Local desktop prototype publication

Double-click `Publish Desktop Release.bat` and select:

- **1. Build and publish - strict release validation**: Requires a clean checkout matching remote main, signing key, and GitHub CLI authentication. Replaces the current version tag and its desktop release if it exists.
- **2. Build only - allow local changes**: Builds from the current working tree (uncommitted changes and unpushed commits allowed) without requiring a signing key or GitHub authentication. Native module verification, desktop smoke acceptance, and SHA-256 generation still run. Dirty builds record `dirty: true` in `installer/build/release-metadata.json` and cannot be published via option 3.
- **3. Publish prepared build - verify release provenance**: Requires a clean checkout matching remote main, signing key, GitHub CLI authentication, and prepared artifacts built from a clean source tree (`dirty: false`).
- **4. Dry run - validate release readiness**: Runs strict release validation without changing GitHub.
- **0. Exit**: Exits the menu.

Command-line flags remain supported for automation: `Publish Desktop Release.bat --replace-existing` performs the same operation as option 1. Use `--build-only` for local builds without publication, `--publish-only --replace-existing` to publish prepared clean artifacts for the exact current commit, or `--dry-run --replace-existing` to validate without changing GitHub.

Replacement stages and verifies the new signed installer and checksums in a draft before moving the tag with a Git lease. It then replaces the previous release and publishes the verified draft. GitHub does not provide an atomic transaction for these operations; if interrupted, inspect the reported staging draft and tag before retrying. Do not use this option for immutable releases, or concurrently with another publisher. This local path publishes desktop assets only and removes any old static ZIP rather than distributing a stale web build. Same-version builds require manual reinstall; the updater only accepts a newer version.

Verify the installer and signed checksum assets in GitHub Releases. Build a static web ZIP locally when needed for IIS; see [Windows Server deployment](windows_server.md).

## Acceptance

Use [testing](../development/testing.md) and existing packaged-runtime acceptance scripts. Reassess open items from [historical desktop performance and reliability](../archive/desktop_performance.md), including cold/warm measurements, update recovery, installer paths and packaged WebView2 behavior. Do not treat previous smoke results as current full-runtime verification.

The sidebar defers automatic update metadata checks for four seconds after mount. A transient network failure receives one retry after three seconds; background failures do not show raw errors or replace the last successful status. Manual checks run immediately (or join an active check), cancel pending retries and show concise failure messages. Failed checks are not cached. Python network failure diagnostics remain local; native release verification and explicit download/install approval are unchanged.
