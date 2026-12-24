"""Build and exercise the Linux amd64 runtime image with synthetic input."""

from __future__ import annotations

import argparse
import http.cookiejar
import io
import json
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from openpyxl import load_workbook


ROOT = Path(__file__).resolve().parents[2]
IMAGE = "fwmigrate:ci-smoke"


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], cwd=ROOT, text=True, capture_output=True, check=False)
    if check and result.returncode:
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        raise RuntimeError(f"docker {' '.join(args[:3])} failed with exit code {result.returncode}")
    return result


_OPENER = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def _request(url: str, *, method: str = "GET", data: bytes | None = None, headers=None, timeout=3):
    request = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        return _OPENER.open(request, timeout=timeout)
    except urllib.error.HTTPError as response:
        return response


def _assert_startup_rejects_missing_extension(image: str) -> None:
    command = (
        "set -u; "
        "ext=$(find /opt/fwmigrate/lib/python3.14/site-packages/fwmigrate/tsf -name '_tsf_native*.so' -print -quit); "
        "test -n \"$ext\" || exit 90; mv \"$ext\" \"$ext.hidden\"; "
        "python /opt/fwmigrate/scripts/build/verify_native_runtime.py --install-root /opt/fwmigrate/lib/python3.14/site-packages "
        ">/tmp/native-check.log 2>&1; status=$?; mv \"$ext.hidden\" \"$ext\"; "
        "cat /tmp/native-check.log; python -c \"assert 'Native runtime verification failed' in open('/tmp/native-check.log').read()\" "
        "&& test $status -ne 0"
    )
    result = _docker("run", "--rm", "--user", "0:0", "--entrypoint", "sh", image, "-c", command, check=False)
    if result.returncode:
        raise RuntimeError(f"Missing-extension startup check failed: {result.stdout}{result.stderr}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=IMAGE, help="Docker image tag to build and/or verify.")
    parser.add_argument("--skip-build", action="store_true", help="Exercise an already-built image without running docker build.")
    args = parser.parse_args(argv)
    image = args.image

    if not args.skip_build:
        _docker("build", "--platform=linux/amd64", "--tag", image, ".")
    _docker(
        "run", "--rm", "--entrypoint", "python", image, "-c",
        "from importlib.resources import files; p=files('fwmigrate').joinpath('analysis','maintenance','lifecycle_data'); assert any(item.name.endswith('.json') for item in p.iterdir())",
    )
    _assert_startup_rejects_missing_extension(image)

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        host_port = sock.getsockname()[1]
    name = f"fwmigrate-smoke-{uuid.uuid4().hex[:10]}"
    _docker(
        "run", "--detach", "--name", name,
        "--publish", f"127.0.0.1:{host_port}:10000",
        "--env", "PORT=10000",
        "--env", "FWMIGRATE_WEB_MODE=public",
        "--env", "FWMIGRATE_NATIVE_MODE=required",
        "--env", "FWMIGRATE_TRUSTED_PROXY_FOR=1",
        "--env", "FWMIGRATE_TRUSTED_PROXY_PROTO=1",
        "--env", "RENDER_EXTERNAL_HOSTNAME=firewall-migration-tool.onrender.com",
        image,
    )
    base = f"http://127.0.0.1:{host_port}"
    try:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                response = _request(base + "/", headers={"Host": "firewall-migration-tool.onrender.com"})
                html = response.read().decode("utf-8")
                break
            except (urllib.error.URLError, TimeoutError, OSError):
                time.sleep(0.5)
        else:
            raise RuntimeError("Gunicorn did not serve the frontend before the readiness deadline")

        asset = re.search(r"(?:src|href)=\"([^\"]*/assets/[^\"]+)\"", html)
        if not asset:
            raise RuntimeError("Built Vite entry asset was not referenced by the root page")
        with _request(base + asset.group(1)) as response:
            if response.status != 200 or not response.read():
                raise RuntimeError("Built Vite asset did not load")

        with _request(base + "/api/capabilities") as response:
            capabilities = json.load(response)
        if capabilities.get("live_device_access") is not False:
            raise RuntimeError("Public image unexpectedly advertises live device access")

        denied = _request(
            base + "/api/collection/test", method="POST", data=b"{}",
            headers={"Content-Type": "application/json"},
        )
        with denied:
            if denied.status != 403:
                raise RuntimeError(f"Public collection route returned {denied.status}, expected 403")

        fixture = (ROOT / "tests/fixtures/example_fortigate.conf").read_bytes()
        boundary = "fwmigrate-smoke-boundary"
        multipart = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"source_vendor\"\r\n\r\nauto\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.conf\"\r\n"
            "Content-Type: text/plain\r\n\r\n"
        ).encode() + fixture + f"\r\n--{boundary}--\r\n".encode()
        with _request(
            base + "/api/preview", method="POST", data=multipart,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}, timeout=60,
        ) as response:
            preview = json.load(response)
        if preview.get("success") is not True or preview.get("vendor") != "fortigate":
            raise RuntimeError("Synthetic FortiGate preview did not return a successful structured result")

        body = json.dumps({"source_vendor": "fortigate", "source_digest": preview["source_digest"]}).encode()
        with _request(
            base + "/api/extract/excel", method="POST", data=body,
            headers={"Content-Type": "application/json"}, timeout=60,
        ) as response:
            if response.status != 200:
                raise RuntimeError(f"/api/extract/excel returned {response.status}: {response.read().decode('utf-8', errors='replace')}")
            workbook_bytes = response.read()
        workbook = load_workbook(io.BytesIO(workbook_bytes), read_only=True, data_only=True)
        try:
            if "Summary" not in workbook.sheetnames:
                raise RuntimeError("FortiGate export is missing its Summary worksheet")
            summary_values = [value for row in workbook["Summary"].iter_rows(values_only=True) for value in row if value is not None]
            if not summary_values or not any("FortiGate" in str(value) for value in summary_values):
                raise RuntimeError("FortiGate export did not contain the expected report content")
        finally:
            workbook.close()

        if _docker("exec", name, "id", "-u").stdout.strip() != "10001":
            raise RuntimeError("Runtime container is not running as the unprivileged application user")
        print("Linux amd64 image smoke passed: startup, 7 native modules, frontend, API, XLSX, public boundary, non-root.")
    except Exception:
        logs = _docker("logs", name, check=False)
        print(logs.stdout)
        print(logs.stderr)
        raise
    finally:
        _docker("rm", "--force", name, check=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
