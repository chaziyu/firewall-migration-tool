"""Compare a candidate RSA signing key from stdin with an embedded public key."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


MAX_PRIVATE_KEY_BYTES = 32 * 1024


def embedded_modulus(header_text: str) -> int:
    declaration = re.search(
        r"kUpdateManifestPublicModulusHex\[\]\s*=\s*((?:\"[0-9a-fA-F]+\"\s*)+);",
        header_text,
        re.DOTALL,
    )
    if not declaration:
        raise ValueError("public modulus declaration missing")
    pieces = re.findall(r'"([0-9a-fA-F]+)"', declaration.group(1))
    encoded = "".join(pieces)
    if len(encoded) != 768:
        raise ValueError("public modulus must encode RSA-3072")
    return int(encoded, 16)


def key_pair_matches(private_pem: bytes, header_text: str) -> bool:
    if not private_pem or len(private_pem) > MAX_PRIVATE_KEY_BYTES:
        return False
    try:
        private_key = serialization.load_pem_private_key(private_pem, password=None)
        expected_modulus = embedded_modulus(header_text)
    except (TypeError, ValueError):
        return False
    if not isinstance(private_key, rsa.RSAPrivateKey):
        return False
    if private_key.key_size != 3072 or private_key.private_numbers().public_numbers.e != 65537:
        return False
    return private_key.private_numbers().public_numbers.n == expected_modulus


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-header", type=Path, required=True)
    args = parser.parse_args()
    if sys.stdin.isatty():
        print("FAIL: provide the candidate key through a protected stdin pipe.", file=sys.stderr)
        return 2
    try:
        header = args.public_header.read_text(encoding="ascii")
        private_pem = sys.stdin.buffer.read(MAX_PRIVATE_KEY_BYTES + 1)
    except OSError:
        print("FAIL: key-pair input could not be read.", file=sys.stderr)
        return 2
    if len(private_pem) > MAX_PRIVATE_KEY_BYTES:
        print("FAIL: key-pair input exceeded the size limit.", file=sys.stderr)
        return 2
    if not key_pair_matches(private_pem, header):
        print("FAIL: candidate RSA-3072 key does not match the public header.", file=sys.stderr)
        return 1
    print("PASS: candidate RSA-3072 key matches the public header.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
