from scripts.diagnostics.inspect_fmc_fqdn_crosswalk import summarize_fqdn_revision
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_objects import add_lina_objects
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


def test_crosswalk_summary_counts_without_source_values():
    config = map_deployment([
        ("objects", None, "NetworkObject", {"name": "A", "isGroup": False, "fqdnId": 1, "ip": ["example.org"]}),
        ("objects", None, "NetworkObject", {"name": "B", "isGroup": False, "fqdnId": 2, "ip": ["192.0.2.1"]}),
        ("objects", None, "NetworkObject", {"name": "C", "isGroup": False, "fqdnId": 3, "ip": ["other.test"]}),
    ], "1", "2")
    add_lina_objects(config, "object network A\n fqdn v4 example.org id 1\n"
                     "object network B\n fqdn v4 192.0.2.1 id 2\n", "member")
    counts, candidates = summarize_fqdn_revision(config)
    assert counts == {"ID_LITERAL_MATCH": 1, "ID_NUMERIC_LITERAL_MATCH": 1, "NATIVE_ONLY": 1}
    assert candidates == 2
