# Desktop Build and Release

## Local builds

Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/build/desktop.ps1 -Mode production` from the repository root. Other supported modes are `fast` and `release`. The hybrid build compiles selected hotspots with Nuitka, packages the backend with PyInstaller, builds the native WebView2 launcher and creates an Inno Setup installer.

Local builds do not require the GitHub update-manifest signing key. See [desktop architecture](../architecture/desktop.md) for runtime design.

## Internal AI provisioning

Distribute the standard generic installer only. Department users import the approved JSON through AI Chat after installation (see [AI Chat providers](README.md#ai-chat-providers)). No corporate endpoint or token is bundled. Existing encrypted user settings remain outside the installation directory across updates.

## Publish a release

The authoritative version is `project.version` in `pyproject.toml`. Push an approved version bump to main to trigger the [Desktop and Static Web Release workflow](../../.github/workflows/release-desktop.yml). It skips existing version tags, builds the EXE and static ZIP in parallel, and publishes only after both builds and their acceptance/checksum gates succeed. Changes to the release workflow also evaluate the current version, allowing an unpublished version to be built when the workflow is corrected.

Use manual workflow dispatch with action `build` for artifact-only verification or `publish` on main to retry an unpublished release. Production mode is the default. Do not run the local publication script concurrently with GitHub Actions. Keep the required manifest signing key configured securely in GitHub Actions; never bypass signing or acceptance. Optional Authenticode signing is unchanged. The web ZIP has a separate SHA256SUMS-Web.txt; the signed desktop updater manifest remains unchanged.

### Local desktop prototype publication

From a clean checkout matching remote main, double-click `Publish Desktop Release.bat` and select **1** to build and publish, replacing the current version tag and its desktop release if it exists. Select **2** for build only, **3** to publish prepared artifacts, **4** for dry run, or **0** to exit. Command-line flags remain supported for automation: `Publish Desktop Release.bat --replace-existing` performs the same operation as option 1. Configure the existing local updater-manifest signing key and authenticate GitHub CLI first. Use `--build-only` to prepare signed artifacts without publishing, or `--publish-only --replace-existing` to publish prepared artifacts for the exact current commit. Use `--dry-run --replace-existing` to validate without changing GitHub.

Replacement stages and verifies the new signed installer and checksums in a draft before moving the tag with a Git lease. It then replaces the previous release and publishes the verified draft. GitHub does not provide an atomic transaction for these operations; if interrupted, inspect the reported staging draft and tag before retrying. Do not use this option for immutable releases, or concurrently with another publisher. This local path publishes desktop assets only and removes any old static ZIP rather than distributing a stale web build. The ordinary GitHub workflow continues to publish both editions for new versions. Same-version builds require manual reinstall; the updater only accepts a newer version.

Verify both artifacts and their checksums for a combined GitHub Release. IIS deployment remains manual.

## Acceptance

Use [testing](../development/testing.md) and existing packaged-runtime acceptance scripts. Reassess open items from [historical desktop performance and reliability](../archive/desktop_performance.md), including cold/warm measurements, update recovery, installer paths and packaged WebView2 behavior. Do not treat previous smoke results as current full-runtime verification.

The sidebar defers automatic update metadata checks for four seconds after mount. A transient network failure receives one retry after three seconds; background failures do not show raw errors or replace the last successful status. Manual checks run immediately (or join an active check), cancel pending retries and show concise failure messages. Failed checks are not cached. Python network failure diagnostics remain local; native release verification and explicit download/install approval are unchanged.
