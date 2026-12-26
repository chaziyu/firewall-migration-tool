import unittest

from migration_transport import RetainedMigration, REF, route_identity, within_budget


class MigrationTransportTests(unittest.TestCase):
    def test_budget_counts_shared_objects_and_none(self):
        large = "x" * 10000
        self.assertFalse(within_budget([None, large], 1000))
        self.assertTrue(within_budget([large, large], 15000))

    def test_retained_artifact_is_pair_scoped(self):
        store = RetainedMigration()
        original = {"commands": ["one", "two"]}
        ref = store.retain("fortigate_to_palo_alto", original)
        self.assertIs(store.resolve("fortigate_to_palo_alto", ref), original)
        with self.assertRaises(LookupError):
            store.resolve("palo_alto_to_fortigate", ref)
        store.clear()
        with self.assertRaises(LookupError):
            store.resolve("fortigate_to_palo_alto", ref)

    def test_projection_keeps_full_evidence_and_all_pages(self):
        store = RetainedMigration()
        # More than 48 MiB of logical JSON evidence, shared in memory to keep the
        # test cheap. The projection must not send the approval back to React.
        evidence = "x" * (1024 * 1024)
        rows = [{"source_name": str(i)} for i in range(1000)]
        original = {"command_count": 2, "commands": ["one", "two"],
                    "decision_document": {"evidence": [evidence] * 50},
                    "report": {"items": rows, "coverage": {"unplanned": [{"source_name": "gap"}]}, "plan_status": "PARTIAL"}}
        view, pages = store.project_artifact("fortigate_to_palo_alto", original)
        self.assertNotIn("decision_document", view)
        self.assertEqual(pages, {"commands": 2, "items": 1000, "unplanned": 1})
        self.assertEqual(view["report"]["items"], [])
        self.assertIs(store.rows(view[REF], "items"), rows)
        self.assertIs(store.resolve("fortigate_to_palo_alto", view), original)
        self.assertEqual(store.rows(view[REF], "commands"), ["one", "two"])

    def test_routes_are_explicit(self):
        self.assertEqual(route_identity("/api/migrate"), (None, None))
        self.assertEqual(route_identity("/api/migration/design/approve"), (None, None))
        self.assertEqual(route_identity("/api/migration/design/generate"), ("fortigate_to_palo_alto", "design/generate"))
        self.assertEqual(route_identity("/api/migration/palo_alto_to_fortigate/design/generate"),
                         ("palo_alto_to_fortigate", "design/generate"))
        self.assertEqual(route_identity("/api/migration/checkpoint_to_fortigate/design/approve"), (None, None))
        self.assertEqual(route_identity("/api/migration/checkpoint_to_palo_alto/build"), (None, None))
        self.assertEqual(route_identity("/api/migration/fortigate_to_juniper_srx/build"), (None, None))
        self.assertEqual(route_identity("/api/migration/fortigate_to_cisco_asa/build"), (None, None))
        self.assertEqual(route_identity("/api/migration/palo_alto_to_cisco_asa/build"), (None, None))
        self.assertEqual(route_identity("/api/migration/browser-artifact-page"), (None, None))

    def test_artifact_page_supports_limit_search_and_status(self):
        from flask import Flask
        from migration_transport import install

        app = Flask(__name__)
        store = install(app)
        rows = [
            {"source_name": "web-srv-1", "status": "mapped"},
            {"source_name": "db-srv-1", "status": "attention"},
            {"source_name": "web-srv-2", "status": "attention"},
        ]
        view, _ = store.project_artifact("fortigate_to_palo_alto", {"report": {"items": rows}})
        self.assertIs(app.extensions["browser_migration_store"], store)
        client = app.test_client()
        resp = client.post("/api/migration/browser-artifact-page", json={
            "ref": view[REF], "field": "items", "offset": 0, "limit": 1, "search": "web", "status": "attention",
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["total_unfiltered"], 3)
        self.assertEqual(data["rows"], [{"source_name": "web-srv-2", "status": "attention"}])

        empty = client.post("/api/migration/browser-artifact-page", json={
            "ref": view[REF], "field": "items", "offset": 0, "search": "does-not-exist",
        })
        self.assertEqual(empty.status_code, 200)
        self.assertEqual(empty.get_json()["rows"], [])
        self.assertEqual(empty.get_json()["total"], 0)

    def test_source_only_generation_retains_pair_scoped_artifact(self):
        from flask import Flask, jsonify, request
        from migration_transport import install

        app = Flask(__name__)
        store = install(app)
        artifact = {"artifact_id": "test", "commands": ["end"], "report": {"items": [], "plan_status": "READY"}}

        @app.post("/api/migration/palo_alto_to_fortigate/design/generate")
        def generate():
            return jsonify({"success": True, "artifact": artifact})

        @app.post("/api/migration/palo_alto_to_fortigate/commands")
        def commands():
            return jsonify({"success": True, "commands": request.get_json()["artifact"]["commands"]})

        client = app.test_client()
        response = client.post("/api/migration/palo_alto_to_fortigate/design/generate", json={"draft_digest": "d"})
        view = response.get_json()["artifact"]
        self.assertIn(REF, view)
        self.assertIs(store.resolve("palo_alto_to_fortigate", view), artifact)
        response = client.post("/api/migration/palo_alto_to_fortigate/commands", json={"artifact": {REF: view[REF]}})
        self.assertEqual(response.get_json()["commands"], ["end"])


if __name__ == "__main__":
    unittest.main()
