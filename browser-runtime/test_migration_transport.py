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
            store.resolve("approval", "fortigate_to_cisco_asa", ref)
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
        self.assertEqual(route_identity("/api/migrate"), ("fortigate_to_palo_alto", "build"))
        self.assertEqual(route_identity("/api/migration/fortigate_to_cisco_asa/build"), ("fortigate_to_cisco_asa", "build"))
        self.assertEqual(route_identity("/api/migration/browser-artifact-page"), (None, None))


if __name__ == "__main__":
    unittest.main()
