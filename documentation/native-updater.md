# Native desktop updater

Packaged desktop builds check GitHub release metadata and download installer assets through WinHTTP in the C++ launcher. The installer is staged under `%LOCALAPPDATA%\FirewallMigrationTool\updates\<attempt-id>`. Before reading an installer digest, the launcher verifies the detached RSA-3072/SHA-256 signature in `SHA256SUMS.txt.sig` against the public key embedded in the launcher. The updater helper repeats this check before recovery or installation. The staged installer must then match the signed `SHA256SUMS.txt` digest. When an Authenticode publisher thumbprint is configured, Windows trust and the publisher pin are also required.

The bridge exposes `update_check`, `update_download`, `update_cancel`, and `install_update`. Download progress is dispatched as the `fw-native-event` event with the name `update_progress`. Source and browser modes keep using the Flask update service. The loopback `prepare-shutdown` route remains in use so the backend can stop admitting work and drain active requests before installation.

## Release signing

The native updater rejects missing, altered, or untrusted manifest signatures. Authenticode validation and publisher pinning remain enabled when a trusted publisher thumbprint is configured.

Local builds can provide:

- `FWMIGRATE_SIGNING_CERT_PATH`: PFX file used to sign the launcher, updater, and setup executable.
- `FWMIGRATE_SIGNING_CERT_PASSWORD`: PFX password.
- `FWMIGRATE_TRUSTED_PUBLISHER_SHA1`: expected signer certificate thumbprint. The build embeds this pin in both native executables.

The release workflow maps the repository Actions secret `UPDATE_MANIFEST_PRIVATE_KEY_PEM_V2` to the signing step's `UPDATE_MANIFEST_PRIVATE_KEY_PEM` environment variable. The signer requires an RSA-3072 PKCS#8 private key matching `scripts/native_launcher/update_manifest_public_key.h`. A missing or mismatched key blocks release publication.

## Compromised signing key rotation

The private key used by the 0.0.18 release was exposed. Never sign with it or add it as a fallback. The V2 public key has SHA-256 fingerprint `d68c7731a4ad6a66bfe1ef94edb52992a03e876deeeee93b5e0cc199fcb0490d` over DER SubjectPublicKeyInfo.

1. Keep releases frozen during the switch. Store the new private key in a separate versioned Actions secret. Generate and transfer it in memory via protected stdin. Never put key bytes in arguments, logs or plaintext files. Before upload, check the pair using `scripts/check_release_manifest_key_pair.py --public-header <candidate-header>`.
2. Merge the matching public header and workflow together without changing the project version. Check the version tag already exists. Do not run older workflows or publish a release during verification.
3. Run Desktop Release manually on the merged revision with the existing tag. Require successful packaged acceptance, manifest signing and native verification. Secret metadata alone cannot establish that the stored key matches. Do not distribute this verification build.
4. Retire the old repository secret `UPDATE_MANIFEST_PRIVATE_KEY_PEM` and remove any remaining copies of the exposed private key before resuming releases. Keep releases frozen on failure. Never restore the compromised key.

### Existing-client bootstrap

Clients built from 0.0.17 and 0.0.18 trust the exposed public key. They cannot authenticate a new-key-only update manifest. A signature made with the exposed key is not trustworthy and cannot securely teach those clients the replacement key.

After cutover, users of those clients must manually install a new-key bootstrap build. Distribute the bootstrap installer and its expected SHA-256 or Authenticode publisher thumbprint through a pre-established channel independent of the release account and update endpoint, such as the organization's authenticated software portal or security distribution channel. If using Authenticode, require a valid Windows trust result and compare the signer thumbprint with the independently supplied value. If no independently trusted Authenticode publisher is configured, compare the installer SHA-256 with the independently supplied digest. Do not treat the compromised manifest signature, the GitHub asset listing alone, or `/latest` as bootstrap authentication.

Users should close the desktop app, verify the bootstrap with that independent value, run its installer as a normal in-place upgrade, then confirm the installed version and that the app opens and reaches API readiness. Once running the replacement launcher, later updates are verified with the new embedded public key.

Authenticode signing is optional. When configured, the workflow reads the PFX from `WINDOWS_CERTIFICATE_PFX_BASE64` and `WINDOWS_CERTIFICATE_PASSWORD`, signs the installer, and embeds its publisher thumbprint in both native executables. If no publisher certificate is configured, manifest signature and installer SHA-256 verification still protect updater packages.

Transaction state is written to `transaction.json` in the attempt directory. If setup is interrupted while the launcher remains usable, the next launcher startup can re-run the verified staged installer. The updater keeps a backup of the current installation and restores it when setup fails, the installed version does not match, or the backend does not become ready. Interrupted rollback is recovered on the next launcher startup. Each recovery revalidates the signed manifest and installer; silent installation and automatic relaunch continue through the existing transaction flow. Failed staging emits a failed progress state and creates a fresh attempt on retry.
