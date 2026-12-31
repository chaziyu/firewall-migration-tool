"""Focused Phase 1+2 PoC coverage for the direct ASGI transport."""
import asyncio
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import asgi_adapter
import wsgi_adapter

SAMPLE_FGT = (
    "#config-version=FGT60F-7.2.0-FW-build1157-220331:opmode=0:vdom=0\n"
    "config system global\n set hostname \"poc-host\"\nend\n"
    "config user local\n edit \"admin\"\n  set passwd ENC SH2abcdef1234567890abcdef1234567890\n next\nend\n"
).encode("utf-8")


def _synthetic_tsf_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("show_system_info.txt", "hostname: synthetic-tsf\nmodel: PA-VM\n")
    return buf.getvalue()


class AsgiPocAdapterTests(unittest.TestCase):
    def setUp(self):
        wsgi_adapter.initialize("http://localhost", wasm_enabled=True, wasm_modules="[]")
        asgi_adapter._app = None
        asgi_adapter.initialize()

    def _asgi(self, path: str, method: str, body: bytes = b"", headers=None, mounted=None, form=None):
        meta = json.dumps({"path": path, "method": method, "headers": headers or [], "form": form or {}})
        return asyncio.run(asgi_adapter.dispatch(meta, body, mounted))

    def test_phase1_sanitizer_workerfs_and_shared_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            small = Path(tmp) / "fg.conf"
            small.write_bytes(SAMPLE_FGT)
            big = Path(tmp) / "big.conf"
            big.write_bytes(SAMPLE_FGT + b"# " + (b"X" * 1_200_000) + b"\n")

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
            self.assertEqual({k.lower(): v for k, v in json.loads(asgi_hdrs_json)}.get("x-fmt-dispatch"), "asgi")
            self.assertTrue(json.loads(asgi_body)["success"])

            big_status, _, big_body = self._asgi(
                "/api/source/sanitize", "POST", mounted=str(big),
                form={"filename": "big.conf", "source_vendor": "fortigate", "mode": "secrets_only"},
            )
            self.assertEqual(big_status, 200)
            self.assertTrue(json.loads(big_body)["success"])

            digest = json.loads(wsgi_body)["source_digest"]
            loaded_req = json.dumps({
                "source_vendor": "fortigate", "source_digest": digest,
                "source_name": "fg.conf", "mode": "secrets_only",
            }).encode("utf-8")
            loaded_status, _, loaded_body = self._asgi(
                "/api/source/sanitize", "POST", loaded_req, [("Content-Type", "application/json")],
            )
            self.assertEqual(loaded_status, 200)
            self.assertTrue(json.loads(loaded_body)["pre_redacted"])

            spoof_req = json.dumps({"fwmigrate.browser_mount": str(small), "source_vendor": "fortigate"}).encode("utf-8")
            self.assertEqual(
                self._asgi("/api/source/sanitize", "POST", spoof_req, [("Content-Type", "application/json")])[0],
                400,
            )

            # Session reset via ASGI clears shared caches for both WSGI and ASGI.
            reset_status, _, _ = self._asgi("/api/session/reset", "POST")
            self.assertEqual(reset_status, 200)
            self.assertEqual(
                self._asgi("/api/source/sanitize", "POST", loaded_req, [("Content-Type", "application/json")])[0],
                410,
            )

    def test_phase2_excel_streaming_tsf_and_desktop_transfer(self):
        # 1. Excel export binary streaming via ASGI + response limit cleanup
        excel_req = json.dumps({
            "source_vendor": "fortigate",
            "source": {"vendor": "fortigate", "source_text": SAMPLE_FGT.decode("utf-8"), "source_name": "fg.conf"},
            "excel_profile": "fast",
        }).encode("utf-8")
        xl_status, xl_hdrs_json, xl_body = self._asgi(
            "/api/extract/excel", "POST", excel_req, [("Content-Type", "application/json")],
        )
        self.assertEqual(xl_status, 200)
        self.assertEqual({k.lower(): v for k, v in json.loads(xl_hdrs_json)}.get("x-fmt-dispatch"), "asgi")
        self.assertTrue(xl_body.startswith(b"PK\x03\x04"))

        # Early 413 abort during streaming must still release export semaphore.
        with patch.object(asgi_adapter, "_max_response_bytes", 16):
            lim_status, _, lim_body = self._asgi(
                "/api/extract/excel", "POST", excel_req, [("Content-Type", "application/json")],
            )
        self.assertEqual(lim_status, 413)
        self.assertEqual(json.loads(lim_body)["error_code"], "browser_response_limit")
        # Subsequent export succeeds (semaphore was released).
        self.assertEqual(
            self._asgi("/api/extract/excel", "POST", excel_req, [("Content-Type", "application/json")])[0],
            200,
        )

        # 2. Desktop native artifact transfer hook on /api/extract/excel
        registered = []
        def _fake_register(stream):
            data = stream.read()
            stream.close()
            registered.append(len(data))
            return "tok-1234", len(data)

        async def _call_desktop():
            scope = {
                "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
                "method": "POST", "scheme": "http", "path": "/api/extract/excel",
                "raw_path": b"/api/extract/excel", "query_string": b"", "root_path": "",
                "headers": [(b"host", b"localhost"), (b"content-type", b"application/json"), (b"content-length", str(len(excel_req)).encode())],
                "client": ("127.0.0.1", 0), "server": ("localhost", 80),
                "fwmigrate.register_artifact": _fake_register,
            }
            sent = False
            out_status, out_headers, out_body = 500, {}, bytearray()
            async def recv():
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": excel_req, "more_body": False}
                return {"type": "http.disconnect"}
            async def snd(msg):
                nonlocal out_status
                if msg["type"] == "http.response.start":
                    out_status = msg["status"]
                    for k, v in msg["headers"]:
                        out_headers[k.decode().lower()] = v.decode()
                elif msg["type"] == "http.response.body":
                    out_body.extend(msg.get("body") or b"")
            await asgi_adapter._app(scope, recv, snd)
            return out_status, out_headers, json.loads(out_body)

        dt_status, dt_headers, dt_json = asyncio.run(_call_desktop())
        self.assertEqual(dt_status, 200)
        self.assertEqual(dt_headers.get("x-desktop-transfer"), "1")
        self.assertEqual(dt_json["token"], "tok-1234")
        self.assertGreater(registered[0], 0)

        # 3. TSF upload (WORKERFS) -> WSGI progress -> ASGI streaming download -> reset
        with tempfile.TemporaryDirectory() as tmp:
            tsf_path = Path(tmp) / "synthetic-tsf.zip"
            tsf_path.write_bytes(_synthetic_tsf_zip())
            up_status, up_hdrs_json, up_body = self._asgi(
                "/api/tsf/upload", "POST", mounted=str(tsf_path),
                form={"filename": "synthetic-tsf.zip"},
            )
            self.assertEqual(up_status, 202)
            self.assertEqual({k.lower(): v for k, v in json.loads(up_hdrs_json)}.get("x-fmt-dispatch"), "asgi")
            job_id = json.loads(up_body)["job_id"]
            prog_status, _, prog_body = wsgi_adapter.dispatch(
                json.dumps({"path": f"/api/tsf/progress/{job_id}", "method": "GET", "headers": []}), b"",
            )
            self.assertEqual(prog_status, 200)
            sid = json.loads(prog_body)["session_id"]

            dl_status, dl_hdrs_json, dl_body = self._asgi(
                f"/api/tsf/download?session_id={sid}&path=show_system_info.txt", "GET",
            )
            self.assertEqual(dl_status, 200)
            self.assertEqual({k.lower(): v for k, v in json.loads(dl_hdrs_json)}.get("x-fmt-dispatch"), "asgi")
            self.assertIn(b"hostname: synthetic-tsf", dl_body)

            # Session reset cleans up TSF sessions too.
            self.assertEqual(self._asgi("/api/session/reset", "POST")[0], 200)
            self.assertIn(
                self._asgi(f"/api/tsf/download?session_id={sid}&path=show_system_info.txt", "GET")[0],
                (400, 404),
            )

    def test_domain1_capabilities_vendors_and_reference_parity(self):
        for route in ("/api/capabilities", "/api/vendors"):
            asgi_status, asgi_hdrs_json, asgi_body = self._asgi(route, "GET")
            wsgi_status, _, wsgi_body = wsgi_adapter.dispatch(
                json.dumps({"path": route, "method": "GET", "headers": []}), b"",
            )
            self.assertEqual(asgi_status, 200)
            self.assertEqual(wsgi_status, 200)
            self.assertEqual({k.lower(): v for k, v in json.loads(asgi_hdrs_json)}.get("x-fmt-dispatch"), "asgi")
            self.assertEqual(json.loads(asgi_body), json.loads(wsgi_body))

        asgi_status, _, asgi_body = self._asgi("/api/reference/cves", "GET")
        self.assertEqual(asgi_status, 200)
        self.assertIsInstance(json.loads(asgi_body), dict)

    def test_domain2_preview_section_analysis_and_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "fg.conf"
            cfg.write_bytes(SAMPLE_FGT)
            st, hdrs, body = self._asgi(
                "/api/preview", "POST", mounted=str(cfg),
                form={"filename": "fg.conf", "source_vendor": "fortigate", "defer_details": "true"},
            )
            self.assertEqual(st, 200)
            self.assertEqual({k.lower(): v for k, v in json.loads(hdrs)}.get("x-fmt-dispatch"), "asgi")
            preview = json.loads(body)
            digest = preview["source_digest"]

            sec_req = json.dumps({
                "source_vendor": "fortigate", "source_digest": digest,
                "evidence_id": preview.get("evidence_id"), "section": "addresses",
                "page": {"offset": 0, "limit": 10, "search": ""},
            }).encode("utf-8")
            sec_st, _, sec_body = self._asgi("/api/preview/section", "POST", sec_req, [("Content-Type", "application/json")])
            self.assertEqual(sec_st, 200)
            self.assertIn("rows", json.loads(sec_body))

            ana_req = json.dumps({
                "source_vendor": "fortigate", "source_digest": digest,
                "evidence_id": preview.get("evidence_id"), "analysis_type": "duplicates",
            }).encode("utf-8")
            ana_st, _, _ = self._asgi("/api/source-objects/analysis", "POST", ana_req, [("Content-Type", "application/json")])
            self.assertEqual(ana_st, 200)

        lc_st, _, lc_body = self._asgi("/api/lifecycle?vendor=fortigate&model=FG-60F&firmware=7.2.0", "GET")
        self.assertEqual(lc_st, 200)
        self.assertIn("lifecycle", json.loads(lc_body))

    def test_domain3_and_4_portable_cli_diagnostics_and_simulators(self):
        src_payload = {
            "source_vendor": "fortigate",
            "source": {"vendor": "fortigate", "source_text": SAMPLE_FGT.decode("utf-8"), "source_name": "fg.conf"},
        }
        body = json.dumps(src_payload).encode("utf-8")
        hdrs = [("Content-Type", "application/json")]

        for route in (
            "/api/fortigate/portable-cli",
            "/api/source/overview",
            "/api/source/audit",
            "/api/source/pm-lookup",
            "/api/source/ssl-to-ipsec",
            "/api/source/policy-lookup",
            "/api/source/route-lookup",
            "/api/source/packet-trace",
        ):
            with self.subTest(route=route):
                st, rh, _ = self._asgi(route, "POST", body, hdrs)
                self.assertEqual(st, 200)
                self.assertEqual({k.lower(): v for k, v in json.loads(rh)}.get("x-fmt-dispatch"), "asgi")

        # Exposure probe stays disabled in browser runtime.
        self.assertEqual(self._asgi("/api/source/exposure-probe", "POST", body, hdrs)[0], 403)

        # PM Lookup Excel export streams PK zip.
        xl_st, _, xl_body = self._asgi("/api/source/pm-lookup/export", "POST", body, hdrs)
        self.assertEqual(xl_st, 200)
        self.assertTrue(xl_body.startswith(b"PK\x03\x04"))

        # Config diff with JSON compare_source.
        diff_body = json.dumps({
            **src_payload,
            "compare_source": {"vendor": "fortigate", "source_text": SAMPLE_FGT.decode("utf-8"), "source_name": "fg2.conf"},
        }).encode("utf-8")
        self.assertEqual(self._asgi("/api/source/config-diff", "POST", diff_body, hdrs)[0], 200)

    def test_domain5_and_6_conversion_where_used_and_backups(self):
        hdrs = [("Content-Type", "application/json")]
        pairs_st, pairs_rh, pairs_body = self._asgi("/api/conversion/pairs", "GET")
        self.assertEqual(pairs_st, 200)
        self.assertEqual({k.lower(): v for k, v in json.loads(pairs_rh)}.get("x-fmt-dispatch"), "asgi")
        self.assertGreater(len(json.loads(pairs_body)["pairs"]), 0)

        # Full conversion lifecycle via ASGI: start -> result -> cli -> export -> delete
        start_body = json.dumps({
            "pair": "fortigate_to_palo_alto",
            "source": {"vendor": "fortigate", "source_text": SAMPLE_FGT.decode("utf-8"), "source_name": "fg.conf"},
        }).encode("utf-8")
        st, _, body = self._asgi("/api/conversion", "POST", start_body, hdrs)
        self.assertEqual(st, 201)
        conv = json.loads(body)
        cid, rev = conv["conversion_id"], conv["revision"]
        self.assertEqual(self._asgi(f"/api/conversion/{cid}/result", "GET")[0], 200)
        self.assertEqual(self._asgi(f"/api/conversion/{cid}/cli?revision={rev}", "GET")[0], 200)
        self.assertEqual(self._asgi(f"/api/conversion/{cid}/export?format=commands&revision={rev}", "GET")[0], 200)
        self.assertEqual(self._asgi(f"/api/conversion/{cid}", "DELETE")[0], 200)

        # Where-used aliases
        wu_body = json.dumps({
            "source_vendor": "fortigate",
            "source": {"vendor": "fortigate", "source_text": SAMPLE_FGT.decode("utf-8"), "source_name": "fg.conf"},
            "query": "admin",
        }).encode("utf-8")
        for route in ("/api/source/where-used", "/api/fg/where-used"):
            self.assertEqual(self._asgi(route, "POST", wu_body, hdrs)[0], 200)

        # Invalid Check Point / FMC mounted uploads reject cleanly with 400
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "invalid.tar"
            bad.write_bytes(b"not an archive")
            self.assertEqual(self._asgi("/api/checkpoint-backup/upload", "POST", mounted=str(bad), form={"filename": "invalid.tar"})[0], 400)
            self.assertEqual(self._asgi("/api/fmc-backup/upload", "POST", mounted=str(bad), form={"filename": "invalid.tar"})[0], 400)

    def test_domain7_tsf_full_lifecycle_via_asgi(self):
        with tempfile.TemporaryDirectory() as tmp:
            tsf_path = Path(tmp) / "synthetic-tsf.zip"
            tsf_path.write_bytes(_synthetic_tsf_zip())
            up_st, _, up_body = self._asgi(
                "/api/tsf/upload", "POST", mounted=str(tsf_path), form={"filename": "synthetic-tsf.zip"},
            )
            self.assertEqual(up_st, 202)
            job_id = json.loads(up_body)["job_id"]
            prog_st, _, prog_body = self._asgi(f"/api/tsf/progress/{job_id}", "GET")
            self.assertEqual(prog_st, 200)
            sid = json.loads(prog_body)["session_id"]

            for route in (
                f"/api/tsf/status?session_id={sid}",
                f"/api/tsf/files?session_id={sid}",
                f"/api/tsf/tree?session_id={sid}",
                f"/api/tsf/file?session_id={sid}&path=show_system_info.txt",
                f"/api/tsf/search?session_id={sid}&mode=filename&q=show",
                f"/api/tsf/overview?session_id={sid}",
                f"/api/tsf/health?session_id={sid}",
                f"/api/tsf/configuration?session_id={sid}",
            ):
                with self.subTest(route=route):
                    self.assertEqual(self._asgi(route, "GET")[0], 200)

            xl_st, _, xl_body = self._asgi(
                "/api/tsf/health/export", "POST",
                json.dumps({"session_id": sid, "format": "excel"}).encode("utf-8"),
                [("Content-Type", "application/json")],
            )
            self.assertEqual(xl_st, 200)
            self.assertTrue(xl_body.startswith(b"PK\x03\x04"))
            self.assertEqual(self._asgi(f"/api/tsf/session/{sid}", "DELETE")[0], 200)

    def test_asgi_transport_and_validation_safety(self):
        self.assertEqual(self._asgi("/api/not-migrated", "GET")[0], 404)
        self.assertEqual(self._asgi("/api/source/sanitize", "GET")[0], 405)
        self.assertEqual(self._asgi("/openapi.json", "GET")[0], 404)
        self.assertEqual(self._asgi("/api/source/sanitize", "POST", mounted=object())[0], 400)
        self.assertEqual(self._asgi("/api/extract/excel", "POST", mounted="/input-1/source")[0], 403)

        bad_payload = json.dumps({"source_vendor": "fortigate", "shift_private_ips": {"leak": "secret-val-99"}}).encode()
        bad_status, _, bad_body = self._asgi(
            "/api/source/sanitize", "POST", bad_payload, [("Content-Type", "application/json")],
        )
        self.assertEqual(bad_status, 400)
        self.assertNotIn(b"secret-val-99", bad_body)

        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / "bad.conf"
            bad_file.write_bytes(b"\xff\xfe\x00")
            utf8_status, _, utf8_body = self._asgi(
                "/api/source/sanitize", "POST", mounted=str(bad_file),
                form={"filename": "bad.conf", "source_vendor": "fortigate"},
            )
        self.assertEqual(utf8_status, 400)
        self.assertIn("UTF-8", json.loads(utf8_body)["error"])


if __name__ == "__main__":
    unittest.main()
