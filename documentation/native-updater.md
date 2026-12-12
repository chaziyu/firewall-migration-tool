# Native desktop updater

Packaged desktop builds check GitHub release metadata and download installer assets through WinHTTP in the C++ launcher. The installer is staged under `%LOCALAPPDATA%\FirewallMigrationTool\updates\<attempt-id>`. Before reading an installer digest, the launcher verifies the detached RSA-3072/SHA-256 signature in `SHA256SUMS.txt.sig` against the public key embedded in the launcher. The updater helper repeats this check before recovery or installation. The staged installer must then match the signed `SHA256SUMS.txt` digest. When an Authenticode publisher thumbprint is configured, Windows trust and the publisher pin are also required.

The bridge exposes `update_check`, `update_download`, `update_cancel`, and `install_update`. Download progress is dispatched as the `fw-native-event` event with the name `update_progress`. Source and browser modes keep using the Flask update service. The loopback `prepare-shutdown` route remains in use so the backend can stop admitting work and drain active requests before installation.

## Release signing

The native updater rejects missing, altered, or untrusted manifest signatures. Authenticode validation and publisher pinning remain enabled when a trusted publisher thumbprint is configured.

Local builds can provide:

- `FWMIGRATE_SIGNING_CERT_PATH`: PFX file used to sign the launcher, updater, and setup executable.
- `FWMIGRATE_SIGNING_CERT_PASSWORD`: PFX password.
- `FWMIGRATE_TRUSTED_PUBLISHER_SHA1`: expected signer certificate thumbprint. The build embeds this pin in both native executables.

The GitHub release workflow requires `UPDATE_MANIFEST_PRIVATE_KEY_PEM` and fails before artifact upload or release publication if it is missing or does not match the embedded public key. Store the unencrypted PKCS#8 RSA-3072 private key only in that GitHub Actions repository secret. The matching public key is embedded in `scripts/native_launcher/update_manifest_public_key.h`.

Authenticode signing is optional. When configured, the workflow reads the PFX from `WINDOWS_CERTIFICATE_PFX_BASE64` and `WINDOWS_CERTIFICATE_PASSWORD`, signs the installer, and embeds its publisher thumbprint in both native executables. If no publisher certificate is configured, manifest signature and installer SHA-256 verification still protect updater packages.

Transaction state is written to `transaction.json` in the attempt directory. If setup is interrupted while the launcher remains usable, the next launcher startup can re-run the verified staged installer. The updater keeps a backup of the current installation and restores it when setup fails, the installed version does not match, or the backend does not become ready. Interrupted rollback is recovered on the next launcher startup. Each recovery revalidates the signed manifest and installer; silent installation and automatic relaunch continue through the existing transaction flow. Failed staging emits a failed progress state and creates a fresh attempt on retry.
