"""Focused PoC regression coverage for the simplified ASGI sanitizer transport."""
import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import asgi_adapter
import wsgi_adapter

SAMPLE_FGT = (
    "#config-version=FGT60F-7.2.0-FW-build1157-220331:opmode=0:vdom=0\n"
    "config system global\n set hostname \"poc-host\"\nend\n"
    "config user local\n edit \"admin\"\n  set passwd ENC SH2abcdef1234567890abcdef1234567890\n next\nend\n"
).encode("utf-8")


class AsgiSanitizerAdapterTests(unittest.TestCase):
    def setUp(self):
        wsgi_adapter.initialize("http://localhost", wasm_enabled=True, wasm_modules="[]")
        asgi_adapter._app = None
        asgi_adapter.initialize()

    def _asgi(self, path: str, method: str, body: bytes = b"", headers=None, mounted=None, form=None):
        meta = json.dumps({"path": path, "method": method, "headers": headers or [], "form": form or {}})
        return asyncio.run(asgi_adapter.dispatch(meta, body, mounted))

    def test_asgi_sanitizer_workerfs_and_shared_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            small = Path(tmp) / "fg.conf"
            small.write_bytes(SAMPLE_FGT)
            big = Path(tmp) / "big.conf"
            big.write_bytes(SAMPLE_FGT + b"# " + (b"X" * 1_200_000) + b"\n")

            # WORKERFS-style mounted file parity vs Flask JSON source
            asgi_status, asgi_hdrs_json, asgi_body = self._asgi(
                "/api/source/sanitize", "POST", mounted=str(small),
                form={"filename": "fg.conf", "source_vendor": "fortigate", "mode": "secrets_only"},
            )
            wsgi_status, _, wsgi_body = wsgi_adapter.dispatch(
                json.dumps({"path": "/api/preview", "method": "POST", "headers": [], "form": {"filename": "fg.conf", "source_vendor": "fortigate", "defer_details": "true"}}),
                b"", str(small),
            )
            self.assertEqual(asgi_status, 200)
            self.assertEqual(wsgi_status, 200)
            asgi_hdrs = {k.lower(): v for k, v in json.loads(asgi_hdrs_json)}
            self.assertEqual(asgi_hdrs.get("x-fmt-dispatch"), "asgi")
            self.assertIn("no-store", asgi_hdrs.get("cache-control", ""))
            self.assertTrue(json.loads(asgi_body)["success"])

            # >1 MiB mounted file runs directly without multipart parsing or threadpool
            big_status, _, big_body = self._asgi(
                "/api/source/sanitize", "POST", mounted=str(big),
                form={"filename": "big.conf", "source_vendor": "fortigate", "mode": "secrets_only"},
            )
            self.assertEqual(big_status, 200)
            self.assertTrue(json.loads(big_body)["success"])

            # Preview via WSGI seeds session + sealed store; ASGI reads via shared owner session
            digest = json.loads(wsgi_body)["source_digest"]
            loaded_req = json.dumps({
                "source_vendor": "fortigate", "source_digest": digest,
                "source_name": "fg.conf", "mode": "secrets_only",
            }).encode("utf-8")
            loaded_status, _, loaded_body = self._asgi(
                "/api/source/sanitize", "POST", loaded_req, [("Content-Type", "application/json")],
            )
            self.assertEqual(loaded_status, 200)
            loaded_data = json.loads(loaded_body)
            self.assertTrue(loaded_data["success"])
            self.assertTrue(loaded_data["pre_redacted"])

            # Caller JSON cannot inject a mounted path
            spoof_req = json.dumps({"fwmigrate.browser_mount": str(small), "source_vendor": "fortigate"}).encode("utf-8")
            self.assertEqual(
                self._asgi("/api/source/sanitize", "POST", spoof_req, [("Content-Type", "application/json")])[0],
                400,
            )

            # Reset clears shared state for both WSGI and ASGI
            wsgi_adapter._reset_workspace_caches()
            self.assertEqual(
                self._asgi("/api/source/sanitize", "POST", loaded_req, [("Content-Type", "application/json")])[0],
                410,
            )

    def test_asgi_transport_and_validation_safety(self):
        # Exact route, method, and mount-type enforcement
        self.assertEqual(self._asgi("/api/capabilities", "GET")[0], 404)
        self.assertEqual(self._asgi("/api/source/sanitize", "GET")[0], 405)
        self.assertEqual(self._asgi("/openapi.json", "GET")[0], 404)
        self.assertEqual(self._asgi("/api/source/sanitize", "POST", mounted=object())[0], 400)

        # Wrong field types via native FastAPI validation never leak raw input
        bad_payload = json.dumps({"source_vendor": "fortigate", "shift_private_ips": {"leak": "secret-val-99"}}).encode()
        bad_status, _, bad_body = self._asgi(
            "/api/source/sanitize", "POST", bad_payload, [("Content-Type", "application/json")],
        )
        self.assertEqual(bad_status, 400)
        self.assertNotIn(b"secret-val-99", bad_body)

        # Invalid UTF-8 mounted file returns safe 400
        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / "bad.conf"
            bad_file.write_bytes(b"\xff\xfe\x00")
            utf8_status, _, utf8_body = self._asgi(
                "/api/source/sanitize", "POST", mounted=str(bad_file),
                form={"filename": "bad.conf", "source_vendor": "fortigate"},
            )
        self.assertEqual(utf8_status, 400)
        self.assertIn("UTF-8", json.loads(utf8_body)["error"])

        # Response size limit returns 413 browser_response_limit and next request still works
        req_body = json.dumps({
            "source_vendor": "fortigate",
            "source": {"source_text": SAMPLE_FGT.decode("utf-8"), "source_name": "fg.conf"},
        }).encode("utf-8")
        with patch.object(asgi_adapter, "_max_response_bytes", 16):
            lim_status, _, lim_body = self._asgi(
                "/api/source/sanitize", "POST", req_body, [("Content-Type", "application/json")],
            )
        self.assertEqual(lim_status, 413)
        self.assertEqual(json.loads(lim_body)["error_code"], "browser_response_limit")

        ok_status, _, _ = self._asgi(
            "/api/source/sanitize", "POST", req_body, [("Content-Type", "application/json")],
        )
        self.assertEqual(ok_status, 200)


if __name__ == "__main__":
    unittest.main()
