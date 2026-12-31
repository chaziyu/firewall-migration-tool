"""Focused PoC regression coverage for the direct ASGI sanitizer transport."""
import asyncio
import json
import unittest
from unittest.mock import patch

import asgi_adapter
import wsgi_adapter

SAMPLE_FGT = (
    "#config-version=FGT60F-7.2.0-FW-build1157-220331:opmode=0:vdom=0\n"
    "config system global\n set hostname \"poc-host\"\nend\n"
    "config user local\n edit \"admin\"\n  set passwd ENC SH2abcdef1234567890abcdef1234567890\n next\nend\n"
).encode("utf-8")


def _multipart_body(boundary: str, fields: dict[str, str], filename: str, content: bytes) -> bytes:
    parts = []
    for k, v in fields.items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
            f"{v}\r\n".encode("utf-8")
        )
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
        + content
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts)


class AsgiSanitizerAdapterTests(unittest.TestCase):
    def setUp(self):
        wsgi_adapter.initialize("http://localhost", wasm_enabled=True, wasm_modules="[]")
        asgi_adapter._app = None
        asgi_adapter.initialize()

    def _asgi(self, path: str, method: str, body: bytes, headers=None):
        meta = json.dumps({"path": path, "method": method, "headers": headers or []})
        return asyncio.run(asgi_adapter.dispatch(meta, body))

    def test_asgi_sanitizer_parity_and_shared_session(self):
        boundary = "----fmtpocboundary"
        mp = _multipart_body(boundary, {"source_vendor": "fortigate", "mode": "secrets_only"}, "fg.conf", SAMPLE_FGT)
        ct_header = f"multipart/form-data; boundary={boundary}"

        # Multipart parity vs Flask
        asgi_status, asgi_hdrs_json, asgi_body = self._asgi(
            "/api/source/sanitize", "POST", mp, [("Content-Type", ct_header)]
        )
        wsgi_status, _, wsgi_body = wsgi_adapter.dispatch(
            json.dumps({"path": "/api/source/sanitize", "method": "POST", "headers": [("Content-Type", ct_header)]}),
            mp,
        )
        self.assertEqual(asgi_status, 200)
        self.assertEqual(wsgi_status, 200)
        asgi_hdrs = {k.lower(): v for k, v in json.loads(asgi_hdrs_json)}
        self.assertEqual(asgi_hdrs.get("x-fmt-dispatch"), "asgi")
        self.assertIn("no-store", asgi_hdrs.get("cache-control", ""))
        self.assertEqual(json.loads(asgi_body), json.loads(wsgi_body))

        # >1 MiB multipart rollover (above Starlette's default 1 MiB spool threshold)
        big_cfg = SAMPLE_FGT + b"# " + (b"X" * 1_200_000) + b"\n"
        big_mp = _multipart_body(boundary, {"source_vendor": "fortigate", "mode": "secrets_only"}, "big.conf", big_cfg)
        big_status, _, big_body = self._asgi(
            "/api/source/sanitize", "POST", big_mp, [("Content-Type", ct_header)]
        )
        self.assertEqual(big_status, 200)
        self.assertTrue(json.loads(big_body)["success"])

        # Preview via WSGI seeds session + sealed source store; ASGI reads it via shared owner session
        prev_mp = _multipart_body(boundary, {"source_vendor": "fortigate", "defer_details": "true"}, "fg.conf", SAMPLE_FGT)
        prev_status, _, prev_body = wsgi_adapter.dispatch(
            json.dumps({"path": "/api/preview", "method": "POST", "headers": [("Content-Type", ct_header)]}),
            prev_mp,
        )
        self.assertEqual(prev_status, 200)
        digest = json.loads(prev_body)["source_digest"]

        loaded_req = json.dumps({
            "source_vendor": "fortigate",
            "source_digest": digest,
            "source_name": "fg.conf",
            "mode": "secrets_only",
        }).encode("utf-8")
        loaded_status, _, loaded_body = self._asgi(
            "/api/source/sanitize", "POST", loaded_req, [("Content-Type", "application/json")]
        )
        self.assertEqual(loaded_status, 200)
        loaded_data = json.loads(loaded_body)
        self.assertTrue(loaded_data["success"])
        self.assertTrue(loaded_data["pre_redacted"])

        # Reset clears shared state for both WSGI and ASGI
        wsgi_adapter._reset_workspace_caches()
        expired_status, _, _ = self._asgi(
            "/api/source/sanitize", "POST", loaded_req, [("Content-Type", "application/json")]
        )
        self.assertEqual(expired_status, 410)

    def test_asgi_transport_and_validation_safety(self):
        # Exact route and method enforcement
        self.assertEqual(self._asgi("/api/capabilities", "GET", b"")[0], 404)
        self.assertEqual(self._asgi("/api/source/sanitize", "GET", b"")[0], 405)
        self.assertEqual(self._asgi("/openapi.json", "GET", b"")[0], 404)

        # Malformed JSON / wrong field types never leak raw input
        bad_payload = json.dumps({"source_vendor": "fortigate", "shift_private_ips": {"leak": "secret-val-99"}}).encode()
        bad_status, _, bad_body = self._asgi(
            "/api/source/sanitize", "POST", bad_payload, [("Content-Type", "application/json")]
        )
        self.assertEqual(bad_status, 400)
        self.assertNotIn(b"secret-val-99", bad_body)

        # Invalid UTF-8 upload returns safe 400
        boundary = "----fmtpocutf8"
        bad_mp = _multipart_body(boundary, {"source_vendor": "fortigate"}, "bad.conf", b"\xff\xfe\x00")
        utf8_status, _, utf8_body = self._asgi(
            "/api/source/sanitize", "POST", bad_mp, [("Content-Type", f"multipart/form-data; boundary={boundary}")]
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
                "/api/source/sanitize", "POST", req_body, [("Content-Type", "application/json")]
            )
        self.assertEqual(lim_status, 413)
        self.assertEqual(json.loads(lim_body)["error_code"], "browser_response_limit")

        # Queue and permits recover cleanly
        ok_status, _, _ = self._asgi(
            "/api/source/sanitize", "POST", req_body, [("Content-Type", "application/json")]
        )
        self.assertEqual(ok_status, 200)


if __name__ == "__main__":
    unittest.main()
