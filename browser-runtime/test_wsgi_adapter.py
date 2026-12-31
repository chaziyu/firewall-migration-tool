"""Focused regression coverage for the worker's WSGI transport boundary."""
import json
import unittest
from unittest.mock import Mock, patch

from werkzeug.wrappers import Response

import wsgi_adapter


class MountedTransportTests(unittest.TestCase):
    def request(self, path, method, mounted, client=None):
        active_client = client or Mock()
        if client is None:
            active_client.open.return_value = Response('{"success":true}', content_type="application/json")
        metadata = json.dumps({"path": path, "method": method, "headers": [], "form": {"filename": "test.conf"}})
        with patch.object(wsgi_adapter, "_client", active_client), patch.object(wsgi_adapter, "_origin", "http://localhost"):
            result = wsgi_adapter.dispatch(metadata, b"", mounted)
        return result, active_client

    def test_wsgi_dispatch(self):
        for mounted in ("", None):
            with self.subTest(mounted=mounted):
                result, client = self.request("/api/capabilities", "GET", mounted)
                self.assertEqual(result[0], 200)
                self.assertNotIn("fwmigrate.browser_mount", client.open.call_args.kwargs["environ_overrides"])
        for route, mount in (("/api/preview", "/input-1/source"), ("/api/tsf/upload", "/input-2/source")):
            with self.subTest(route=route):
                result, client = self.request(route, "POST", mount)
                self.assertEqual(result[0], 200)
                self.assertEqual(client.open.call_args.kwargs["environ_overrides"]["fwmigrate.browser_mount"], mount)

    def test_wsgi_transport_safety(self):
        result, client = self.request("/api/capabilities", "GET", "/input-1/source")
        self.assertEqual(result[0], 403)
        client.open.assert_not_called()

        result, client = self.request("/api/preview", "POST", object())
        self.assertEqual(result[0], 400)
        client.open.assert_not_called()

        # Streamed response exceeding the ceiling stops early and closes the iterator.
        closed = False
        chunks_yielded = 0

        def _stream():
            nonlocal closed, chunks_yielded
            try:
                for chunk in (b"123456", b"789012", b"never-read"):
                    chunks_yielded += 1
                    yield chunk
            finally:
                closed = True

        fake_client = Mock()
        fake_client.open.return_value = Response(_stream(), content_type="application/octet-stream")
        with patch.object(wsgi_adapter, "MAX_RESPONSE_BYTES", 10):
            result, _ = self.request("/api/capabilities", "GET", None, client=fake_client)
        self.assertEqual(result[0], 413)
        self.assertEqual(json.loads(result[2])["error_code"], "browser_response_limit")
        self.assertTrue(closed)
        self.assertEqual(chunks_yielded, 2)

    def test_wsgi_session_reset(self):
        with patch.object(wsgi_adapter.gc, "collect") as collect:
            for route in ("/api/conversion", "/api/conversion/abc", "/api/conversion/abc/export"):
                result, client = self.request(route, "POST", None)
                self.assertEqual(result[0], 200)
                client.application.extensions.get.assert_not_called()
            collect.assert_not_called()

        client = Mock()
        with patch.object(wsgi_adapter, "_client", client):
            wsgi_adapter._reset_workspace_caches()
        client.application.extensions.get.assert_any_call("conversion_engine")
        client.application.extensions.get.return_value.clear_all.assert_called()


if __name__ == "__main__":
    unittest.main()
