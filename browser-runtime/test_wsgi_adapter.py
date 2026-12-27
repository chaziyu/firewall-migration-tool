"""Regression coverage for the worker's mounted-file transport boundary."""
import json
import unittest
from unittest.mock import Mock, patch

from werkzeug.wrappers import Response

import wsgi_adapter


class MountedTransportTests(unittest.TestCase):
    def request(self, path, method, mounted):
        client = Mock()
        client.open.return_value = Response('{"success":true}', content_type="application/json")
        metadata = json.dumps({"path": path, "method": method, "headers": [], "form": {"filename": "test.conf"}})
        with patch.object(wsgi_adapter, "_client", client), patch.object(wsgi_adapter, "_origin", "http://localhost"):
            result = wsgi_adapter.dispatch(metadata, b"", mounted)
        return result, client

    def test_no_mount_sentinel_allows_ordinary_requests(self):
        for mounted in ("", None):
            with self.subTest(mounted=mounted):
                result, client = self.request("/api/capabilities", "GET", mounted)
                self.assertEqual(result[0], 200)
                self.assertNotIn("fwmigrate.browser_mount", client.open.call_args.kwargs["environ_overrides"])

    def test_mount_is_forwarded_only_to_supported_route(self):
        result, client = self.request("/api/preview", "POST", "/input-1/source")
        self.assertEqual(result[0], 200)
        self.assertEqual(client.open.call_args.kwargs["environ_overrides"]["fwmigrate.browser_mount"], "/input-1/source")
        result, client = self.request("/api/capabilities", "GET", "/input-1/source")
        self.assertEqual(result[0], 403)
        client.open.assert_not_called()

    def test_tsf_mount_uses_shared_offline_transport(self):
        result, client = self.request("/api/tsf/upload", "POST", "/input-2/source")
        self.assertEqual(result[0], 200)
        self.assertEqual(client.open.call_args.kwargs["environ_overrides"]["fwmigrate.browser_mount"], "/input-2/source")

    def test_conversion_requests_do_not_flush_bounded_cache(self):
        with patch.object(wsgi_adapter.gc, "collect") as collect:
            for route in ("/api/conversion", "/api/conversion/abc", "/api/conversion/abc/export"):
                result, client = self.request(route, "POST", None)
                self.assertEqual(result[0], 200)
                client.application.extensions.get.assert_not_called()
            collect.assert_not_called()

    def test_reset_clears_retained_conversions(self):
        client = Mock()
        with patch.object(wsgi_adapter, "_client", client):
            wsgi_adapter._reset_workspace_caches()
        client.application.extensions.get.assert_any_call("conversion_engine")
        client.application.extensions.get.return_value.clear_all.assert_called()

    def test_invalid_mount_type_is_rejected(self):
        result, client = self.request("/api/preview", "POST", object())
        self.assertEqual(result[0], 400)
        client.open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
