"""Opt-in local export of archived intrusion layer rule-state evidence."""
import csv
from pathlib import Path

from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import deployment_records, selected_deployment_database
from fwmigrate.vendors.cisco_ftd.fmc.backup.intrusion_rule_evidence import LAYER_STATE_HEADERS, layer_state_rows


def export_layer_states(path, catalog, archive_id, revision, output):
    """Write a new CSV, removing incomplete output if processing fails."""
    output = Path(output)
    accounting = {}
    with selected_deployment_database(path, catalog, archive_id, revision) as (connection, *_):
        with output.open("x", encoding="utf-8", newline="") as handle:
            try:
                writer = csv.writer(handle)
                writer.writerow(LAYER_STATE_HEADERS)
                rows = deployment_records(connection, kinds={"IntrusionLayer"})
                writer.writerows(layer_state_rows(rows, archive_id, revision, accounting))
            except BaseException:
                handle.close()
                output.unlink(missing_ok=True)
                raise
    return {"status": "ARCHIVED_UNVERIFIED", "semantic_acceptance": "NOT_VERIFIED", "accounting": accounting}
