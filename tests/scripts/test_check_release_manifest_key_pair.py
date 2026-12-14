from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pathlib import Path
import subprocess
import sys

import pytest

pytestmark = pytest.mark.packaging

from scripts.release.check_release_manifest_key_pair import key_pair_matches


def private_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def header(key: rsa.RSAPrivateKey) -> str:
    modulus = key.public_key().public_numbers().n.to_bytes(384, "big").hex()
    return f'#pragma once\nstatic constexpr char kUpdateManifestPublicModulusHex[] = "{modulus}";\n'


def test_candidate_private_key_matches_only_its_rsa_3072_public_header() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    unrelated = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    assert key_pair_matches(private_pem(key), header(key))
    assert not key_pair_matches(private_pem(unrelated), header(key))
    assert not key_pair_matches(b"not a private key", header(key))
    assert not key_pair_matches(private_pem(key), "#pragma once\n")


def test_candidate_key_must_be_rsa_3072() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert not key_pair_matches(private_pem(key), header(key))


def test_key_pair_cli_reads_private_key_from_stdin_without_echoing_it(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    header_path = tmp_path / "candidate-public.h"
    header_path.write_text(header(key), encoding="ascii")
    script = Path(__file__).resolve().parents[2] / "scripts/release/check_release_manifest_key_pair.py"

    match = subprocess.run(
        [sys.executable, str(script), "--public-header", str(header_path)],
        input=private_pem(key), capture_output=True, check=False,
    )
    mismatch = subprocess.run(
        [sys.executable, str(script), "--public-header", str(header_path)],
        input=private_pem(rsa.generate_private_key(public_exponent=65537, key_size=3072)),
        capture_output=True, check=False,
    )

    assert match.returncode == 0
    assert b"PASS" in match.stdout
    assert match.stdout not in private_pem(key)
    assert mismatch.returncode == 1
    assert b"PRIVATE KEY" not in mismatch.stdout + mismatch.stderr
