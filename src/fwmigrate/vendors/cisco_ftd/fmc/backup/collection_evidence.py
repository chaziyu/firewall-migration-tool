"""Describe archived input coverage for reports without claiming live collection."""


def archived_collection_parts(config):
    meta = config.source_metadata
    accounting = meta.get("deployment_accounting", {})
    parts = [{"name": "Selected deployment database", "status": "ARCHIVED_PARTIAL", "complete": False,
              "count": sum(table.get("rows", 0) for table in accounting.values()),
              "failure_reason": "Selected archived tables and supported records only"}]
    snapshot = meta.get("vms_vpn", {})
    parts.append({"name": "Revision VMS snapshot", "status": snapshot.get("status", "UNAVAILABLE"),
                  "complete": False, "count": None,
                  "failure_reason": "Snapshot interpretation and deployment applicability remain partial"})
    lina = meta.get("lina_evidence")
    parts.append({"name": "Selected LINA member", "status": lina.get("selection", "UNVERIFIED") if lina else "UNAVAILABLE",
                  "complete": False, "count": None,
                  "failure_reason": "Member identity and configuration completeness are unverified"})
    parts.append({"name": "Manager relationships", "status": "CANDIDATE_ONLY", "complete": False, "count": None,
                  "failure_reason": "Manager evidence does not establish revision state"})
    return parts
