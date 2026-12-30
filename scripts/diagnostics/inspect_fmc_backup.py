"""Explicit local FMC inventory. Never serialize source values or dynamic keys."""

import argparse
from collections import Counter, defaultdict
import gzip
from io import BytesIO
import json
from pathlib import Path
import re
import tarfile
import tempfile
from uuid import UUID
import zipfile

from fwmigrate.application.source.cisco_ftd.fmc.backup.workflow import analyze_backup_revision
from fwmigrate.collection.contracts import CollectionError
from fwmigrate.vendors.cisco_ftd.fmc.backup.field_coverage import FIELDS
from fwmigrate.collection.cisco_ftd.fmc.backup.archive import (
    BackupLimits,
    BackupTarInfo,
    BoundedReader,
    RetainedArtifacts,
    checked_members,
    device_archive,
    index_backup,
    member_kind,
    outer_members,
    recommended_cli,
    safe_path,
    _DEVICE,
)
from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import (
    _MAPPED_TYPES,
    _MAX_INTRUSION_LAYER_BYTES,
    _MAX_JSON_BYTES,
    _MAX_ROWS,
    _TABLES,
    _TYPES,
    _source_columns,
    open_database,
    selected_deployment_database,
)
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.adapter import _read_snapshot, _FIELDS
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.config import _ACP_SELECTORS

KEYS = set(
    """name type uuid domainUuid deviceUuid ip isGroup refUuids fqdnId code port protocol version
action apps comments destDynamicObjects destIse destNetworks destZones disabled filePolicy id ipsPolicy
ise logging services sourceDynamicObjects sourceNetworks sourcePorts sourceTunnelTags sourceZones timeRange
urls users varset vlanTags attributes group interfaceGroupUuidList interfaceType literal mtu physicalInterface
securityZoneUuid sensorPolicyUuid subInterfaceId vlanTag advanced defaultRule description ruleSets rules
objects literals beginning end files syslog snmp dc useGlobalLogging enabled value filter app securityIntelligence
snort3IpsPolicy urlCategories categories ranges addresses interfaces policyUuid policyId""".split()
)
KEYS.update(set().union(*FIELDS.values()))
KEYS.update(
    "security_group_tags location_ips endpoint_profile_ids tags lists safe_search safe_search_action orig_client_networks syslogSeverity geoBlocking htmlResponses certVisibilityEnabled tlsFingerprintEnabled".split()
)
XML_TAGS = set(
    """type name comment target-type approving-activities last-approving-activity-id DBString refs
vms-object node-name change display-name sub-type source-type data address mask networks format key map value
url-list literals-list vms-policy destinations internal-group-avps sources destination-ports vms-policies
vms-policy-container from-zones condition extension to-zones source-ports vms-policy-data id uuid version""".split()
)
TABLES = set(
    """DEPLOYMENT_INFO REQUIRED_PACKAGES APPLYER_VERSION_INFO POLICY_LAST_UPDATED_USERS POLICY_STATUS
REVISIONS RAW_DATA FIREWALL_RULE_CACHE DEVICE_FILELIST_MAP FILE_TYPE FILE_TYPE_CATEGORY FILE_TYPE_CATEGORY_MAP
FILE_TYPE_CATEGORY_MAP_MASTER FILE_RULES FILE_TYPE_RULE_MAP FILE_RULE_GROUPS FILE_RULE_GROUP_MAP ENDPOINT_PROFILE
SECURITY_GROUP USER_GROUP_NUMBER REALM_INFO ENCRYPTION_BYTES REALM_OBJECT_FOR_PROXY SSL_FILES SSL_RULE_CACHE
ADDRESS_SPACE_ID_MAP NGFW_VRF_INTERFACE_DATA GEOLOCATION_IPV4_COUNTRY GEOLOCATION_IPV6_COUNTRY LINA_CONFIG
MULTI_DEVICE_DEPLOY_TYPE DEPLOYMENT_METADATA LINA_FILE_DEPLOYMENT LINA_DIR_PURGE POLICY_ROLLBACK_INFO POLICY_NGFW_SFR_PF_SETTING
OBJECTS POLICIES DEVICE_POLICY_MAP POLICY_OBJECT_MAP CSM_POLICY_OBJECT_MAP DEVICE_OBJECT_MAP
OBJECT_OBJECT_MAP CSM_REFERRED_OBJECTS IPS_RULE_OVERRIDES IPS_RULE_GROUP_OVERRIDES IPS_RULES CUSTOM_IPS_RULE_METADATA
DEVICE_PG_DIRTYING_ACT_IDS_INFO POLICY_BB_DIRTYING_ACT_IDS_INFO RULE_GROUPS RULE_GROUP_ACTIONS ALERT_CONFIGURATION_OPTIONS
DOMAIN_HIERARCHY NAP_OVERRIDES UNSUPPORTED_IPS_RULES""".split()
)
COLUMNS = set(
    "uuid name type data id device_id policy_id object_id device_uuid policy_uuid object_uuid version".split()
)
COLUMNS.update(
    """base_policy_uuid contained_uuid container_uuid domain_id domain_uuid gid group_id group_uuid
parent_id policy_rev rule_id rule_index rule_name si_uuid rev rev_uuid delta_cli full_cli delta_cli_checksum
ref_id interfaces vrf_name tag tag_type deleted ise_uuid description dep_key dep_value device_version gid
action reference rule_action sid threshold platform_type config_end_index config_start_index""".split()
)
CLI = set(
    """host subnet range fqdn network-object group-object nat arp multicast-routing sysopt
object object-group nat interface route ipv6 router network neighbor redistribute ssh http icmp
dhcpd dhcprelay ip sla track vrf route-map access-list service service-object port-object vlan nameif mtu
security-level channel-group standby shutdown tunnel-group crypto dns logging ntp snmp-server""".split()
)
SECRET = re.compile(
    "password|secret|token|credential|private.?key|community|pre.shared|passphrase|hash|psk",
    re.I,
)
FILES = dict(
    inventory="archive_inventory",
    schema="database_schema",
    records="record_types",
    fields="field_coverage",
    relationships="relationship_inventory",
    lina="lina_coverage",
    coverage="mapper_coverage",
)


def schema(db):
    result = []
    for (name,) in db.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' LIMIT 1025"
    ):
        if len(result) >= 1024:
            raise ValueError("Schema limit")
        table = name.upper() if name.upper() in TABLES else None
        columns = []
        rows = None
        if table and _source_columns(db, table.lower()) is not None:
            rows = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for row in db.execute(f"PRAGMA table_info({table})"):
                columns.append(
                    [
                        row[1].lower() if row[1].lower() in COLUMNS else "other",
                        row[2].upper()
                        if row[2].upper() in {"TEXT", "INTEGER", "BLOB", "REAL"}
                        else "other",
                    ]
                )
        result.append(
            {
                "table": table or "unsupported",
                "columns": columns,
                "rows": rows,
                "status": "inventoried" if rows is not None else "unsupported",
            }
        )
    return result


def inspect_records(db, report):
    stats = defaultdict(Counter)
    fields = defaultdict(Counter)
    ids = Counter()
    links = Counter()
    aliases = {}
    budget = 256 * 1024**2

    def walk(value, path, depth=0):
        if depth > 24 or len(fields) > 50000:
            raise ValueError("Field limit")
        counts = fields[path]
        counts[type(value).__name__] += 1
        if value in ([], {}, ""):
            counts["empty"] += 1
        if type(value) in (int, bool) and value in (0, 1):
            counts["binary_candidate"] += 1
        if isinstance(value, dict):
            for key, child in value.items():
                if SECRET.search(key):
                    counts["excluded"] += 1
                    continue
                walk(child, path + "." + (key if key in KEYS else "*"), depth + 1)
        elif isinstance(value, list):
            for child in value:
                walk(child, path + "[]", depth + 1)
        elif isinstance(value, str) and len(value) == 36:
            try:
                uid = UUID(value)
            except ValueError:
                return
            counts["uuid"] += 1
            if depth == 1 and path.endswith(".uuid"):
                ids[uid] += 1
            elif len(links) < 300000:
                links[path, uid] += 1
            else:
                raise ValueError("Relationship limit")

    for table in (*_TABLES, "raw_data"):
        if table == "raw_data" and not _source_columns(db, table):
            continue
        if not {"type", "data"} <= (_source_columns(db, table) or set()):
            raise ValueError("Unsupported schema")
        query = (
            f"SELECT CASE WHEN length(type)<=128 THEN type END, "
            f"CASE WHEN length(CAST(data AS BLOB)) <= CASE WHEN type COLLATE BINARY = 'IntrusionLayer' "
            f"THEN ? ELSE ? END THEN data END FROM {table} LIMIT ?"
        )
        for i, (kind, raw) in enumerate(
            db.execute(query, (_MAX_INTRUSION_LAYER_BYTES, _MAX_JSON_BYTES, _MAX_ROWS + 1))
        ):
            if i >= _MAX_ROWS:
                raise ValueError("Row limit")
            if table == "raw_data" and kind in {
                "netmap_num",
                "domain_name",
                "device_name",
                "device_info",
                "ApplicationDetectors",
                "geolocation_country_list",
                "ntp",
            }:
                pass
            elif kind not in _TYPES:
                kind = aliases.setdefault(kind, f"Other{len(aliases) + 1}")
            key = table + "." + kind
            stats[key]["rows"] += 1
            budget -= len(raw) if isinstance(raw, (bytes, str)) else 0
            if budget < 0:
                raise ValueError("Payload limit")
            try:
                obj = json.loads(raw)
            except TypeError, ValueError, RecursionError:
                obj = None
            if table == "raw_data":
                stats[key]["shape_" + type(obj).__name__] += 1
                if isinstance(obj, list):
                    stats[key]["list_entries"] += len(obj)
                    continue
            if isinstance(obj, dict):
                stats[key]["decoded"] += 1
                walk(obj, key)
            else:
                stats[key]["invalid_or_oversize"] += 1
    for key, entry in stats.items():
        for field in FIELDS.get(key.split(".")[1], ()):
            info = fields[key + "." + field]
            present = sum(
                info[t]
                for t in ("dict", "list", "str", "int", "bool", "NoneType", "float")
            )
            if present < entry["decoded"]:
                info["missing"] = entry["decoded"] - present
    refs = defaultdict(Counter)
    for (path, uid), n in links.items():
        refs[path][
            "unique_candidate"
            if ids[uid] == 1
            else "ambiguous"
            if ids[uid]
            else "no_payload_anchor"
        ] += n
    report["records"] = stats
    report["fields"] = fields
    report["relationships"] = refs
    report["coverage"] = {
        key: "candidate" if key.split(".")[1] in _MAPPED_TYPES else "unsupported"
        for key in stats
    }


def _member_format(name):
    lower = name.lower()
    for suffix, label in ((".tar.gz", "tar_gzip"), (".tgz", "tar_gzip"), (".gz", "gzip"),
                          (".sql", "sql"), (".xml", "xml"), (".json", "json"),
                          (".db", "database"), (".sqlite", "database"), (".zip", "zip"),
                          (".txt", "text"), (".cfg", "config")):
        if lower.endswith(suffix):
            return label
    return "no_recognized_suffix"


def _container_inventory(archive, member, kind):
    """Inspect one bounded container level without extracting or returning names."""
    limit = 8 * 1024**2
    if member.size > limit:
        return {"status": "SIZE_LIMIT"}
    stream = archive.extractfile(member)
    if stream is None:
        return {"status": "UNAVAILABLE"}
    counts = Counter()
    try:
        with stream:
            if kind == "zip":
                with zipfile.ZipFile(BytesIO(stream.read(limit + 1))) as nested:
                    entries = nested.infolist()
                    if len(entries) > 4096 or sum(e.file_size for e in entries) > limit:
                        return {"status": "SIZE_LIMIT"}
                    seen = set()
                    for entry in entries:
                        name = safe_path(entry.filename)
                        if name in seen:
                            return {"status": "DUPLICATE_ENTRY"}
                        seen.add(name)
                        counts["directory" if entry.is_dir() else _member_format(name)] += 1
            else:
                with gzip.GzipFile(fileobj=stream) as compressed:
                    bounded = BoundedReader(compressed, limit)
                    with tarfile.open(fileobj=bounded, mode="r|", tarinfo=BackupTarInfo, stream=True) as nested:
                        for name, entry in checked_members(nested, BackupLimits(entries=4096, expanded_bytes=limit)):
                            counts["directory" if entry.isdir() else _member_format(name)] += 1
                    while bounded.read(65536):
                        pass
    except (CollectionError, OSError, EOFError, tarfile.TarError, zipfile.BadZipFile, ValueError):
        return {"status": "UNVERIFIED_CONTAINER"}
    return {"status": "METADATA_ONLY", "member_formats": dict(counts)}


def archive_discovery(path, catalog, selected, *, deep_containers=False):
    """Count all TAR members without exposing paths or opening unknown payloads."""
    outer, formats, containers = Counter(), Counter(), []
    skipped_containers = 0
    with outer_members(path, BackupLimits()) as (archive, entries):
        for name, member in entries:
            if not member.isreg():
                outer["non_regular"] += 1
            elif re.fullmatch(r"var/tmp/[^/]+/db\.[A-Za-z_]{1,80}\.dump\.gz", name):
                outer["manager_sql_dump_gzip"] += 1
            elif name.lower().endswith((".tgz", ".tar.gz")):
                outer["compressed_tar_candidate"] += 1
                if deep_containers:
                    if len(containers) < 8:
                        containers.append({"scope": "outer", **_container_inventory(archive, member, "tar_gzip")})
                    else:
                        skipped_containers += 1
            elif name.lower().endswith(".gz"):
                outer["gzip_other"] += 1
            else:
                outer["unclassified"] += 1
                formats[("outer", _member_format(name))] += 1
    nested = Counter()
    with device_archive(path, BackupLimits(), outer_index=catalog.outer_index) as archive:
        for name, member in checked_members(archive, BackupLimits()):
            match = _DEVICE.fullmatch(name)
            if not member.isreg():
                nested["non_regular"] += 1
            elif match and match[3]:
                kind = member_kind(match[3])
                nested[kind] += 1
                if kind == "other":
                    formats[("revision_other", _member_format(name))] += 1
            else:
                nested["outside_revision"] += 1
                kind = _member_format(name)
                formats[("outside_revision", kind)] += 1
                if deep_containers and kind in {"tar_gzip", "zip"}:
                    if len(containers) < 8:
                        containers.append({"scope": "nested", **_container_inventory(archive, member, kind)})
                    else:
                        skipped_containers += 1
    members = {member.path: member for revision in catalog.revisions for member in revision.members}
    return {
        "outer_member_classes": dict(outer),
        "nested_member_classes": dict(nested),
        "unclassified_formats": {scope + "/" + kind: count for (scope, kind), count in formats.items()},
        "indexed_revision_member_classes": dict(Counter(member.kind for member in members.values())),
        "selected_member_classes": dict(Counter(member.kind for member in selected.members)),
        "scope": "TAR_METADATA_ONLY",
        "unclassified_payloads_inspected": False,
        **({"container_metadata": containers, "containers_skipped_by_count": skipped_containers}
           if deep_containers else {}),
    }


def inspect_selected(path, catalog, selected, cache, *, deep_containers=False):
    result = {
        "inventory": {
            "revisions": len(catalog.revisions),
            "groups": catalog.archive_group_count,
            "selected_members": Counter(m.kind for m in selected.members),
        }
    }
    result["inventory"]["discovery"] = archive_discovery(path, catalog, selected, deep_containers=deep_containers)
    with selected_deployment_database(
        path,
        catalog,
        selected.archive_id,
        selected.revision,
        retained=cache,
        cli_member=recommended_cli(selected)[0],
        include_snapshot=True,
    ) as parts:
        db, cli, companion, snapshot = parts
        result["schema"] = {"deployment": schema(db)}
        if companion:
            with open_database(companion) as other:
                result["schema"]["policy"] = schema(other)
        if "full_cli" in (_source_columns(db, "lina_config") or ()):
            result["inventory"]["populated_full_cli_rows"] = db.execute(
                "SELECT COUNT(*) FROM lina_config WHERE length(full_cli)>0"
            ).fetchone()[0]
        inspect_records(db, result)
        if snapshot:
            allowed = XML_TAGS.union(_FIELDS, *_FIELDS.values(),
                                    *(path.split("/") for path in _ACP_SELECTORS),
                                    {"actions", "ips-profile", "rule-name", "si-rules"})
            root = _read_snapshot(snapshot)
            known = set(_FIELDS) | set(_TYPES) | {
                "ManualNat64Rule", "SecurityIntelligencePolicy", "PixF1InterfaceTable",
                "PixStaticRouteTable", "UnifiedNGFWRule", "UnifiedNGFWDefaultAction",
            }
            result["inventory"]["snapshot_types"] = {
                "policies": Counter(n.findtext("type") if n.findtext("type") in known else "other"
                                    for n in root.iter("vms-policy")),
                "objects": Counter(n.findtext("type") if n.findtext("type") in {
                    "Network", "SecurityZone", "PortObject", "URLObject", "SecurityIntelligence",
                    "VariableSet", "IDReferrerObject", "InterfaceRole", "Ike2", "TransformSet2",
                    "PoolObjectIPv4", "AAAGroupServer", "CAServer",
                } else "other" for n in root.iter("vms-object")),
            }
            stack = [(root, "snapshot")]
            while stack:
                node, prefix = stack.pop()
                if len(prefix) > 512:
                    raise ValueError("XML depth limit")
                key = prefix + "." + (node.tag if node.tag in allowed else "*")
                if len(result["fields"]) > 50000:
                    raise ValueError("XML path limit")
                result["fields"][key]["elements"] += 1
                if node.text and node.text.strip():
                    result["fields"][key]["populated"] += 1
                for attr in node.attrib:
                    result["fields"][key][
                        attr if attr in allowed else "other_attributes"
                    ] += 1
                stack.extend((child, key) for child in node)
        from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_system import system_statement_evidence

        commands = Counter()
        system_commands = Counter()
        if cli and cli.stat().st_size <= BackupLimits().cli_bytes:
            for line in cli.read_text("utf8", errors="replace").splitlines():
                if evidence := system_statement_evidence(line.strip(), bool(line[:1].isspace())):
                    family = line.strip().lower().removeprefix("no ").split()[0]
                    system_commands[family + "." + evidence[2]] += 1
                    if evidence[3]:
                        system_commands[family + "." + evidence[3]] += 1
                words = line.lower().split()
                if words and not words[0].startswith(("!", ":")):
                    commands[
                        "excluded"
                        if SECRET.search(line)
                        else words[0]
                        if words[0] in CLI
                        else "unsupported"
                    ] += 1
        result["lina"] = commands
        result["lina_system_statements"] = system_commands
    return result


def relationship_map_summary(maps):
    """Keep identifiers out of generated diagnostic reports."""
    fields = {"status", "rows", "valid_rows", "unsupported_rows", "duplicate_rows", "device_matches",
              "policy_candidates", "explicit_pairs", "candidate_encoding", "encoding", "matched_edge_count",
              "source_field_match_counts", "uuid_candidate_count"}
    result = {}
    for table, info in maps.items():
        row = {key: value for key, value in info.items() if key in fields}
        if "records" in info:
            row["record_status_counts"] = dict(Counter(record.get("status", "UNVERIFIED") for record in info["records"]))
        if crosswalk := info.get("manager_crosswalk"):
            row["manager_crosswalk"] = {
                key: crosswalk[key] for key in ("status", "map_encoding_candidate", "manager_encoding_candidates")
                if key in crosswalk
            }
            row["manager_crosswalk"]["record_count"] = len(crosswalk.get("records", ()))
        result[table] = row
    return result


def compare_mapping(path, catalog, selected, cache, report):
    analysis = analyze_backup_revision(
        path, catalog, selected.archive_id, selected.revision, retained=cache
    )
    metadata = analysis.config.source_metadata
    report["vms_mapping"] = metadata.get("vms_configuration", {})
    report["vms_access_bindings"] = dict(Counter(
        entry.get("status", "UNVERIFIED")
        for item in analysis.config.native_resources
        if item.source_attributes.get("resource_type") == "VMSAccessControlRule"
        for binding in item.raw_extra.get("native_bindings", {}).values()
        for entry in binding.get("entries", [])
    ))
    report["lina_system_mapping"] = metadata.get("lina_system_statement_counts", {})
    discovery = [item.raw_extra for item in analysis.config.native_resources
                 if item.source_attributes.get("resource_type") == "NetworkDiscovery"]
    rules = [rule for item in discovery for rule in item.get("rules", [])]
    report["discovery_mapping"] = {
        "policies": len(discovery), "rules": len(rules),
        "literal_networks": sum(entry["type"] == "literal" for rule in rules for entry in rule.get("networks", [])),
        "object_networks": sum(entry["type"] == "object" for rule in rules for entry in rule.get("networks", [])),
        "unverified_networks": sum(rule.get("networks_unverified_count", 0) for rule in rules),
    }
    report["management_field_outcomes"] = [
        {key: row[key] for key in ("name", "status", "count")}
        for row in metadata.get("field_accounting", [])
        if row["name"].split(".", 1)[0] in
        {"AlertConfig", "IdentityRealm", "NGFWHA", "NetworkDiscovery", "PKI_ExternalCA"}
    ]
    revision = metadata.get("revision_link_evidence", {})
    report["relationships"].update(
        {
            "selected_revision": relationship_map_summary(revision.get("maps", {})),
            "device_policy_candidates": len(revision.get("links", [])),
            "manager_only": Counter(
                item["table"]
                for item in metadata.get("manager_link_evidence", {}).get(
                    "references", []
                )
            ),
            "resolved": len(analysis.derived.resolved_references),
            "findings": Counter(
                item.status for item in analysis.derived.unresolved_references
            ),
        }
    )
    for kind, counts in metadata["auxiliary_accounting"].items():
        if counts.get("partial") or counts.get("inventory_only"):
            report["coverage"]["raw_data." + kind] = "partial" if counts.get("partial") else "inventory_only"
    report["coverage"] = {
        "auxiliary": metadata["auxiliary_accounting"],
        "native_types": report["coverage"],
        "records": metadata["record_accounting"],
        "fields": metadata["field_accounting"],
        "shapes": metadata["field_shapes"],
        "vms_configuration": report["vms_mapping"],
        "vms_access_bindings": report["vms_access_bindings"],
    }
    report["lina"]["ambiguous"] = sum(
        row.get("native_candidate_count", 0) > 1
        for row in metadata.get("lina_interface_reconciliation", [])
    )
    report["lina"]["routing_statements"] = metadata.get("lina_system_evidence", {}).get(
        "routing_statement_count", 0
    )
    report["lina"]["nat_outcomes"] = metadata.get("lina_nat_evidence", {})
    report["inventory"]["repositories"] = {
        "deployment": "selected revision",
        "policy": revision.get("status", "unavailable"),
        "snapshot": "schema inventoried"
        if any(k.startswith("snapshot.") for k in report["fields"])
        else "unavailable",
        "manager": "association candidates only",
        "other": "uninterpreted",
        "cli": "selected candidate" if selected.cli_candidates else "unavailable",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("--mode", choices=["all", *FILES], default="all")
    parser.add_argument("--device", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--deep-containers", action="store_true", help="Inspect bounded nested container metadata")
    parser.add_argument(
        "--output", type=Path, default=Path(tempfile.gettempdir()) / "fmc-diagnostics"
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        cache = RetainedArtifacts(Path(directory))
        catalog = index_backup(args.archive, retained=cache)
        selected = catalog.select(args.device, args.revision)
        report = inspect_selected(args.archive, catalog, selected, cache, deep_containers=args.deep_containers)
        if args.mode in ("all", "coverage", "relationships", "lina"):
            compare_mapping(args.archive, catalog, selected, cache, report)
        dest = (
            args.output
            / f"group-{catalog.revisions.index(selected)}-rev-{int(args.revision)}"
        )
        dest.mkdir(parents=True, exist_ok=True)
        for mode, name in FILES.items():
            if args.mode in ("all", mode):
                (dest / (name + ".json")).write_text(
                    json.dumps(report[mode], indent=2), encoding="utf8"
                )
        if args.mode in ("all", "coverage"):
            gaps = [
                "# Selected revision gaps",
                "UUID matches are candidates only. Dynamic keys are masked.",
            ]
            gaps.extend(
                f"- {k} {v}"
                for k, v in report["coverage"]["native_types"].items()
                if v in {"unsupported", "partial", "inventory_only"}
            )
            gaps.extend(
                f"- {row['name']} {row['status']} ({row['count']}) "
                f"field shapes {dict(report['coverage']['shapes'].get(row['name'], {}))}"
                for row in report["coverage"]["fields"]
                if row["status"] in {"Unsupported", "Partial", "Unverified"}
            )
            gaps.extend(
                f"- {name} masked occurrences {dict(counts)}"
                for name, counts in sorted(report["coverage"]["shapes"].items()) if name.endswith(".other")
            )
            gaps.extend(
                f"- {k} masked field" for k in report["fields"] if k.endswith(".*")
            )
            (dest / "extraction_gaps.md").write_text("\n".join(gaps), encoding="utf8")
        print(
            dest.name,
            sum(c["rows"] for c in report["records"].values()),
            len(report["fields"]),
        )


if __name__ == "__main__":
    main()
