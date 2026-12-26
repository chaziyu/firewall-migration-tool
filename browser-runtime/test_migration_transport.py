import unittest

from migration_transport import RetainedMigration, REF, route_identity, within_budget


class MigrationTransportTests(unittest.TestCase):
    def test_budget_counts_shared_objects_and_none(self):
        large = "x" * 10000
        self.assertFalse(within_budget([None, large], 1000))
        self.assertTrue(within_budget([large, large], 15000))

    def test_retained_approval_is_pair_scoped(self):
        store = RetainedMigration()
        original = {"decision_document": {"rows": [1, 2]}}
        ref = store.retain("approval", "fortigate_to_palo_alto", original)
        self.assertIs(store.resolve("approval", "fortigate_to_palo_alto", ref), original)
        with self.assertRaises(LookupError):
            store.resolve("approval", "palo_alto_to_fortigate", ref)
        store.clear()
        with self.assertRaises(LookupError):
            store.resolve("approval", "fortigate_to_palo_alto", ref)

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
        self.assertIs(store.resolve("artifact", "fortigate_to_palo_alto", view), original)
        self.assertEqual(store.rows(view[REF], "commands"), ["one", "two"])

    def test_routes_are_explicit(self):
        self.assertEqual(route_identity("/api/migrate"), (None, None))
        self.assertEqual(route_identity("/api/migration/design/approve"), (None, None))
        self.assertEqual(route_identity("/api/migration/design/generate"), ("fortigate_to_palo_alto", "build"))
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


if __name__ == "__main__":
    unittest.main()
