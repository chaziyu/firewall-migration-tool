# Native desktop updater

Packaged desktop builds check GitHub release metadata and download installer assets through WinHTTP in the C++ launcher. The installer is staged under `%LOCALAPPDATA%\FirewallMigrationTool\updates\<attempt-id>`. The staged installer must match `SHA256SUMS.txt`, pass Windows Authenticode validation, and match the configured publisher SHA-1 thumbprint before the handoff is written.

The bridge exposes `update_check`, `update_download`, `update_cancel`, and `install_update`. Download progress is dispatched as the `fw-native-event` event with the name `update_progress`. Source and browser modes keep using the Flask update service. The loopback `prepare-shutdown` route remains in use so the backend can stop admitting work and drain active requests before installation.

## Release signing

The native updater fails closed when no trusted publisher thumbprint is configured. Unsigned packages and packages signed by a different publisher cannot be installed in-app.

Local builds can provide:

- `FWMIGRATE_SIGNING_CERT_PATH`: PFX file used to sign the launcher, updater, and setup executable.
- `FWMIGRATE_SIGNING_CERT_PASSWORD`: PFX password.
- `FWMIGRATE_TRUSTED_PUBLISHER_SHA1`: expected signer certificate thumbprint. The build embeds this pin in both native executables.

The GitHub release workflow reads the PFX from `WINDOWS_CERTIFICATE_PFX_BASE64` and `WINDOWS_CERTIFICATE_PASSWORD` secrets. If those secrets are absent, the build still produces an installer, but its native in-app updater has no trusted publisher pin and rejects updates. Configure the signing secrets before publishing updater-compatible releases.

Transaction state is written to `transaction.json` in the attempt directory. If setup is interrupted while the launcher remains usable, the next launcher startup can re-run the verified staged installer. The updater keeps a backup of the current installation and restores it when setup fails, the installed version does not match, or the backend does not become ready. Interrupted rollback is recovered on the next launcher startup. Recovery and rollback use the verified staged installer and journal state; package signing is still required for the normal in-app update flow.
