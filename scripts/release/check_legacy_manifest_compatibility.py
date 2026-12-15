"""Build a tagged legacy verifier and confirm it rejects a new-key signature."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.release.check_release_manifest_key_pair import embedded_modulus


LEGACY_FILES = (
    "tests/scripts/verify_release_manifest.cpp",
    "scripts/native_launcher/update_manifest_signature.h",
    "scripts/native_launcher/update_manifest_public_key.h",
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default="v0.0.18")
    parser.add_argument("--compiler", default=shutil.which("cl.exe"))
    args = parser.parse_args()
    if not args.compiler:
        parser.error("cl.exe was not found; run from an x64 Visual Studio developer prompt")

    with tempfile.TemporaryDirectory(prefix="fwmigrate-legacy-key-compat-") as temporary:
        root = Path(temporary)
        for relative in LEGACY_FILES:
            content = subprocess.run(
                ["git", "show", f"{args.tag}:{relative}"],
                cwd=ROOT, check=True, capture_output=True,
            ).stdout
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)

        old_header = (root / LEGACY_FILES[2]).read_text(encoding="utf-8")
        old_modulus = embedded_modulus(old_header)
        new_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        while new_key.public_key().public_numbers().n == old_modulus:
            new_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        manifest = f"{hashlib.sha256(b'synthetic rotated-key payload').hexdigest()}  fixture.exe\n".encode("ascii")
        signature = base64.b64encode(new_key.sign(manifest, padding.PKCS1v15(), hashes.SHA256()))
        (root / "SHA256SUMS.txt").write_bytes(manifest)
        (root / "SHA256SUMS.txt.sig").write_bytes(signature)

        verifier = root / "legacy-verifier.exe"
        build = subprocess.run(
            [args.compiler, "/nologo", "/EHsc", "/std:c++17",
             str(root / LEGACY_FILES[0]), "bcrypt.lib", "crypt32.lib", "/link", f"/OUT:{verifier}"],
            cwd=root, capture_output=True, text=True,
        )
        if build.returncode:
            raise SystemExit(f"Tagged legacy verifier build failed ({build.returncode}):\n{build.stdout}\n{build.stderr}")
        probe = subprocess.run([str(verifier)], cwd=root, check=False)
        if probe.returncode != 1:
            raise SystemExit(f"Legacy verifier returned {probe.returncode}; expected rejection code 1.")

        current_header = (ROOT / "scripts/native_launcher/update_manifest_public_key.h").read_text(encoding="ascii")
        result = {
            "tag": args.tag,
            "legacy_key_matches_current_header": old_modulus == embedded_modulus(current_header),
            "new_key_signature_rejected": True,
            "legacy_verifier_exit_code": probe.returncode,
            "private_key_persisted": False,
        }
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
