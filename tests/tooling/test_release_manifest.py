import base64
import hashlib

import pytest

pytestmark = pytest.mark.packaging

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from scripts.release import sign_release_manifest


def make_package(private_key=None):
    private_key = private_key or rsa.generate_private_key(public_exponent=65537, key_size=3072)
    installer = b"synthetic installer package"
    filename = "FirewallMigrationTool-Setup-9.9.9.exe"
    manifest = f"{hashlib.sha256(installer).hexdigest()}  {filename}\n".encode()
    signature = base64.b64encode(private_key.sign(manifest, padding.PKCS1v15(), hashes.SHA256()))
    return private_key.public_key(), manifest, signature, installer, filename


def test_signed_update_package_is_accepted(rsa_3072_keypair):
    public_key, manifest, signature, installer, filename = make_package(rsa_3072_keypair[0])

    assert sign_release_manifest.verify_update_package(manifest, signature, installer, filename, public_key)


def test_tampered_manifest_and_installer_are_rejected(rsa_3072_keypair):
    public_key, manifest, signature, installer, filename = make_package(rsa_3072_keypair[0])

    assert not sign_release_manifest.verify_update_package(
        manifest.replace(b"  ", b" ", 1), signature, installer, filename, public_key
    )
    assert not sign_release_manifest.verify_update_package(
        manifest, signature, installer + b"tampered", filename, public_key
    )


def test_unsigned_and_untrusted_manifests_are_rejected(rsa_3072_keypair):
    trusted, manifest, signature, installer, filename = make_package(rsa_3072_keypair[0])
    untrusted = rsa_3072_keypair[1].public_key()

    assert not sign_release_manifest.verify_update_package(manifest, b"", installer, filename, trusted)
    assert not sign_release_manifest.verify_update_package(manifest, signature, installer, filename, untrusted)


def test_release_signer_must_match_embedded_updater_key(rsa_3072_keypair):
    unrelated = rsa_3072_keypair[1]
    private_pem = unrelated.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    try:
        sign_release_manifest.sign_manifest(b"signed fixture\n", private_pem)
    except ValueError as exc:
        assert "does not match the embedded" in str(exc)
    else:
        raise AssertionError("An untrusted signing key must not sign a release manifest.")


def test_embedded_public_key_is_rsa_3072():
    assert sign_release_manifest.trusted_public_key().key_size == 3072
