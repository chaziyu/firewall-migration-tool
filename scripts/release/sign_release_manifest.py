"""Create the detached signature required by the native desktop updater."""

from __future__ import annotations

import base64
import hashlib
import os
import re
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[2]
PUBLIC_KEY_HEADER = ROOT / "scripts/native_launcher/update_manifest_public_key.h"


def trusted_public_key() -> rsa.RSAPublicKey:
    header = PUBLIC_KEY_HEADER.read_text(encoding="ascii")
    match = re.search(r'kUpdateManifestPublicModulusHex\[\]\s*=\s*\n\s*"([0-9a-f]+)"', header)
    if not match or len(match.group(1)) != 768:
        raise ValueError("Embedded update manifest public key is malformed.")
    return rsa.RSAPublicNumbers(65537, int(match.group(1), 16)).public_key()


def sign_manifest(manifest: bytes, private_key_pem: bytes) -> bytes:
    if not manifest:
        raise ValueError("Refusing to sign an empty release manifest.")
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size != 3072:
        raise ValueError("Update manifest signing key must be an unencrypted RSA-3072 private key.")
    trusted = trusted_public_key().public_numbers()
    if private_key.public_key().public_numbers() != trusted:
        raise ValueError("Update manifest signing key does not match the embedded updater trust key.")
    signature = private_key.sign(manifest, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(signature)


def verify_signed_manifest(manifest: bytes, signature: bytes, public_key: rsa.RSAPublicKey) -> bool:
    if not manifest or len(manifest) > 1024 * 1024 or len(signature) > 8192:
        return False
    try:
        signature_bytes = base64.b64decode(signature, validate=True)
        if len(signature_bytes) != public_key.key_size // 8:
            return False
        public_key.verify(signature_bytes, manifest, padding.PKCS1v15(), hashes.SHA256())
    except Exception:
        # Invalid signatures and malformed encodings are untrusted package input.
        return False
    return True


def verify_update_package(
    manifest: bytes,
    signature: bytes,
    installer: bytes,
    filename: str,
    public_key: rsa.RSAPublicKey,
) -> bool:
    """Match native ordering: authenticate manifest, then compare installer digest."""
    if not verify_signed_manifest(manifest, signature, public_key):
        return False
    actual = hashlib.sha256(installer).hexdigest()
    try:
        lines = manifest.decode("utf-8", errors="strict").lstrip("\ufeff").splitlines()
    except UnicodeDecodeError:
        return False
    for line in lines:
        fields = line.split()
        if len(fields) >= 2 and fields[1].removeprefix("*") == filename:
            digest = fields[0]
            return len(digest) == 64 and all(char in "0123456789abcdefABCDEF" for char in digest) and actual == digest.lower()
    return False


def main() -> None:
    key = os.environ.get("UPDATE_MANIFEST_PRIVATE_KEY_PEM", "").encode("utf-8")
    if not key:
        raise SystemExit("Missing UPDATE_MANIFEST_PRIVATE_KEY_PEM input. Configure the local signing key with UPDATE_MANIFEST_PRIVATE_KEY_PATH or UPDATE_MANIFEST_PRIVATE_KEY_PEM.")
    manifest_path = ROOT / "installer/SHA256SUMS.txt"
    manifest = manifest_path.read_bytes()
    signature = sign_manifest(manifest, key)
    public_key = trusted_public_key()
    if not verify_signed_manifest(manifest, signature, public_key):
        raise SystemExit("Generated release manifest signature failed verification.")
    installers = list(manifest_path.parent.glob("FirewallMigrationTool-Setup-*.exe"))
    if not installers or any(
        not verify_update_package(manifest, signature, installer.read_bytes(), installer.name, public_key)
        for installer in installers
    ):
        raise SystemExit("A release installer does not match the signed SHA-256 manifest.")
    (manifest_path.parent / "SHA256SUMS.txt.sig").write_bytes(signature)


if __name__ == "__main__":
    main()
