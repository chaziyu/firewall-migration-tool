"""Unit tests for the unified /api/conversion browser transport helpers."""

import unittest

from flask import Flask

from migration_transport import install, route_identity, within_budget


class MigrationTransportTests(unittest.TestCase):
    def test_budget_counts_shared_objects_and_none(self):
        large = "x" * 10000
        self.assertFalse(within_budget([None, large], 1000))
        self.assertTrue(within_budget([large, large], 15000))

    def test_routes_match_only_unified_conversion_api(self):
        self.assertEqual(route_identity("/api/conversion/pairs"), ("all", "pairs"))
        self.assertEqual(route_identity("/api/conversion"), ("session", "start"))
        self.assertEqual(route_identity("/api/conversion/abc123"), ("abc123", "update_or_delete"))
        self.assertEqual(route_identity("/api/conversion/abc123/result"), ("abc123", "result"))
        self.assertEqual(route_identity("/api/conversion/abc123/export"), ("abc123", "export"))
        self.assertEqual(route_identity("/api/conversion/abc123/unknown"), (None, None))
        # Retired legacy endpoints must not be recognized.
        self.assertEqual(route_identity("/api/migrate"), (None, None))
        self.assertEqual(route_identity("/api/migration/design/approve"), (None, None))
        self.assertEqual(route_identity("/api/migration/design/generate"), (None, None))
        self.assertEqual(route_identity("/api/migration/palo_alto_to_fortigate/design/generate"), (None, None))
        self.assertEqual(route_identity("/api/migration/checkpoint_to_fortigate/design/approve"), (None, None))
        self.assertEqual(route_identity("/api/migration/browser-artifact-page"), (None, None))

    def test_install_clears_conversion_engine_on_session_reset(self):
        cleared = []

        class _FakeEngine:
            def clear_all(self):
                cleared.append(True)

        app = Flask(__name__)
        engine = _FakeEngine()
        app.extensions["conversion_engine"] = engine
        self.assertIs(install(app), engine)

        @app.post("/api/session/reset")
        def reset():
            return {"ok": True}

        client = app.test_client()
        resp = client.post("/api/session/reset")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(cleared, [True])


if __name__ == "__main__":
    unittest.main()
