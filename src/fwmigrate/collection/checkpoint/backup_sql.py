"""Read allowlisted PostgreSQL COPY fields without executing SQL.

FWSET is retained temporarily for selected objects and mapped before export.
The exclusive revision window remains an unverified hypothesis.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from typing import BinaryIO

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text

from .backup_kernels import NATIVE
from .backup_mgmt import build_management_responses

MAX_SQL_BYTES = 2 * 1024**3
MAX_LINE_BYTES = 16 * 1024**2
MAX_ROWS = 400_000
MAX_INVENTORY = 15_000
MAX_REFERENCES = 2048
MAX_RETAINED_BYTES = 96 * 1024**2
_COPY_BATCH_ROWS = 128
_COPY_BATCH_BYTES = 512 * 1024
MAX_SCHEMA_TABLE_BLOCKS = 1024
MAX_SCHEMA_COLUMN_NAMES = 64
MAX_SCHEMA_COLUMN_NAMES_TOTAL = 16_384
_SCHEMA_NAME = re.compile(r"[a-z_][a-z0-9_]{0,79}")
_SENSITIVE_COLUMN = re.compile(r"password|passwd|secret|credential|private.?key|passphrase|token|psk|community", re.I)
_METADATA_TABLES = frozenset({
    "domainversion", "linkschema", "dleconvertedobject_data", "jpa2ftslogrecord", "tasknotification",
    "abstractauditlogbase", "auditlogoperation_data", "auditlogschema", "worksessionaudit",
    "classwritepermission", "securityprofile_readprimitives", "permissionprimitive", "permissionroleprimitive_data",
})
_CONFIG_CANDIDATE_TABLES = frozenset({
    "networkinterface_data", "gatewaynetwork_data", "networktopologysettings_data", "networkantispoofingsettings_data",
    "dbindexport_data", "jt_db_index_port_port_set_data",
})
_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_CLASS_NAME = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+")
_COPY = re.compile(rb'COPY (?:public\.)?(\w+) \(([^)]*)\) FROM stdin;')
_REV = frozenset(("domainid", "dlesession", "fromversion", "toversion", "deleted"))
_REVISION_BUCKET_FIELDS = tuple(sorted(_REV | {"editingsession"}))
_FWSET_TABLES = frozenset({
    b"network_objects", b"services", b"times", b"communities", b"globals", b"cluster_members", b"identity_roles",
    b"ad_users", b"ad_groups", b"users", b"cp_administrators",
    b"ldap", b"authentication_objects", b"user_check_interactions",
    b"rulebase_tracks", b"tracks", b"ssl_inspection", b"ips_signatures",
})
_UNVERSIONED_EVIDENCE_TABLES = frozenset({
    "domainworksession", "installstatus", "installpolicyresponse",
})
_NAT = {
    "ct_nat_rule_" + key + "_data": field for key, field in (
        ("original_src", "originalsrc"), ("original_dst", "originaldst"),
        ("original_svc", "originalsvc"), ("translated_src", "translatedsrc"),
        ("translated_dst", "translateddst"), ("translated_svc", "translatedsvc"),
        ("install_on_targets", "installontargets"),
    )
}
_SECURITY_INVENTORY = frozenset({
    "impliedpolicy_data", "impliedrulebase_data", "impliedsection_data", "impliedrule_data",
    "simplifiedthreatpolicy_data", "threatpreventionprofile_data", "threatbladeexception_data",
    "threatrulebase_data", "threatrulebasesection_data", "threatrule_data",
    "threatexceptionrule_data", "threatexceptionsgroup_data", "threatexceptionrulebase_data",
    "tlsinspectionpolicy_data", "tlsinspectionrulebase_data", "tlsrule_data", "tlsrulebasesection_data",
    "mobileapplicationsrule_data", "mobileapplicationsrulebase_data", "mobileapplicationsrulebasesection_data",
    "mobileprofilepolicy_data", "mobileprofilerule_data", "mobileprofilerulebase_data", "mobileprofilerulebasesections_data",
    "policylayersrelation_data",
})
_FIELDS = {
    "domainversion": {"domainid", "currentversion"},
    "linkschema": {"objid", "sourcefieldspath", "sourceobjectclassname", "sourcefieldcollection"},
    "domainworksession": {
        "objid", "domainid", "dlesession", "publishnumber", "alignedtopublishnumber",
        "publishtime", "sessionversion", "state", "inwork", "worksessionid",
    },
    "installstatus": {
        "objid", "domainid", "cluster", "target", "installdate", "worksession",
    },
    "installpolicyresponse": {
        "objid", "domainid", "cluster", "gatewayid", "policyid", "statuscode",
        "fastinstallstatus", "worksession",
    },
    "tag_data": {"objid", "checkpointobjid", "name", "displayname", "family", "fixed", "value_", "valuetype"},
    "folder_data": {"objid", "checkpointobjid", "name", "displayname", "fullpath", "leaf", "level_"},
    "domainbase_data": {"objid", "name", "domaintype"},
    "policypackage_data": {
        "objid", "checkpointobjid", "name", "accesspolicycontainer",
        "installationtargets", "useaccesspolicy", "usenatpolicy", "comments", "usethreatpolicy", "usetlspolicy",
        "usedesktopsecuritypolicy", "useqospolicy", "traditionalvpn", "threatpolicy", "tlsinspectionpolicy",
        "simplifiedthreatpolicy",
    },
    "accesspolicycontainer_data": {"objid", "accesspolicy", "natpolicy"},
    "accesspolicy_data": {"objid", "name"},
    "accessctrlrulebase_data": {
        "objid", "checkpointobjid", "name", "firewallon", "applicationssiteson",
        "sharedlayer", "implicitcleanupdrop", "comments", "dataawarenesson", "mobileaccesson", "simplifiedvpnmode",
        "xffdetectionon",
    },
    "accessctrlsection_data": {"objid", "name"},
    "accessctrlrule_data": {
        "objid", "checkpointobjid", "name", "num", "ruleactionsetting_action",
        "srcs", "dsts", "svcs", "applications", "datatypes", "vpn", "timeobjects", "installontargets",
        "src_negated", "dst_negated", "svc_negated", "app_negated", "datatypes_negated", "inlinelayer", "track",
        "comments", "useaccounting", "uselogperconnection", "uselogpersession", "enablefirewallsession",
        "alerttype", "vpnmode", "datatypedirection", "numhierarchical",
    },
    "natrule_data": {"objid", "checkpointobjid", "name", "num", "natmethod", "autogenerated", "comments", "ruleblocknumber"},
    "natrulebase_data": {"objid", "name"},
    "natpolicy_data": {"objid", "name", "rulebase"},
    "natsection_data": {"objid", "name"},
    "natsharedsection_data": {"objid", "name"},
    "natsharedsectioncontainer_data": {
        "objid", "natrangestaticsharedsection", "natnetworkstaticsharedsection",
        "natrangehidesharedsection", "natnetworkhidesharedsection",
        "natmachinehidesharedsection", "natmachinestaticsharedsection",
    },
    "policy_specific_gateways_data": {"owner_id", "specificgateways"},
    "policy_exclude_gateways_data": {"owner_id", "excludegateways"},
    "globaldomainassignment_data": {
        "objid", "assigneddomain", "globaldomain", "globaldomainversionid",
        "globalobjects", "assignmentstatus",
    },
    "track_data": {
        "objid", "checkpointobjid", "name", "trackingtype", "alerttype", "applicationlevel", "datalevel",
        "enableaccounting", "enablelogperconnection", "enablelogpersession", "includemode",
        "overrideglobaltimeout", "supportanycontent", "timeout",
    },
    "dbindexappfwobject_data": {"objid", "cpid"},
    "ct_policy_with_layers_layers_data": {"owner_id", "layers", "layer_order"},
    "rulebaseentitylocalinstance_data": {
        "objid", "entity", "entitytype", "owner", "parenteli", "parententity",
        "position_", "enabled", "effectivelyenabled", "policypackageid", "overriddeneliid", "overrideenabled", "shared",
    },
    "rulebaseaction_data": {"objid", "name", "displayname"},
    "dleobjectderef_data": {"objid", "checkpointobjid", "name", "cpmitype", "cpmitable", "fwset"},
    "dbindexnetworkobject_data": {"objid", "cpmitype", "ipaddr", "ipaddr6", "netmask", "netmask6"},
    "gatewayview_data": {"objid", "originalobjid", "versionname", "osname"},
    "port_data": {"objid", "ownerid", "startport", "endport"},
    "link_data": {"objid", "sourceobjectid", "destinationobjectid", "fieldpath", "linkschemaid", "broken"},
    **{table: {"objid", "checkpointobjid", "name"} for table in _SECURITY_INVENTORY},
    "threatrule_data": {
        "objid", "checkpointobjid", "name", "action", "track", "num",
        "src_negated", "dst_negated", "svc_negated", "scope_negated",
        "exceptions", "enableeventapp", "enableforensics", "ipsrule",
        "packetcapture", "performanceoptimized", "ruletype",
    },
    "networkinterface_data": {"objid", "checkpointobjid", "name", "gatewayowner", "gatewaynetwork",
                              "ipv4address", "ipv4masklength", "ipv6address", "ipv6masklength", "mtu",
                              "parentinterfacename", "linkduplex", "linkspeed", "state",
                              "antispoof", "clusterinterface", "monitoredbycluster", "primaryvip", "vpntrusted"},
    "gatewaynetwork_data": {"objid", "checkpointobjid", "name", "gatewayowner",
                            "clusternetworksyncorder", "clusternetworktype", "hasvip", "monitored", "syncnetwork"},
    "networktopologysettings_data": {"objid", "checkpointobjid", "topologycalculationtype"},
    "networkantispoofingsettings_data": {"objid", "checkpointobjid", "performantispoofing",
                                         "antispoofingaction", "antispoofingtrackingaction", "excludepackets"},
    "threatrulebasesection_data": {"objid", "checkpointobjid", "name"},
    "ct_threat_rule_src_field_srcs_data": {"owner_id", "srcs"},
    "ct_threat_rule_dst_field_dsts_data": {"owner_id", "dsts"},
    "ct_threat_rule_svc_field_svcs_data": {"owner_id", "svcs"},
    "ct_threat_rule_scope_field_scope_data": {"owner_id", "scope"},
    "threatrule_installontargets_data": {"threatrule_objid", "installontargets"},
    **{table: {"owner_id", field} for table, field in _NAT.items()},
}
_FIELDS.update({
    "impliedrule_data": {"objid", "checkpointobjid", "name", "impliedposition", "srcs", "dsts", "services",
                         "installontargets", "vpn", "negatesrcs", "negatedsts", "negateservices",
                         "ruleactionsetting_action", "track", "num"},
    "tlsrule_data": {"objid", "checkpointobjid", "name", "action", "blades", "certificate", "srcs", "dsts",
                     "svcs", "sitecategories", "installontargets", "src_negated", "dst_negated", "svc_negated",
                     "app_negated", "track", "num"},
    "tlsinspectionrulebase_data": {"objid", "checkpointobjid", "name", "tlsinspectionlayertype", "sharedlayer", "defaultlayer"},
    "threatexceptionrule_data": {"objid", "checkpointobjid", "name", "action", "track", "num", "srcs_negated",
                                 "dsts_negated", "svcs_negated", "scope_negated", "protection_site_negated",
                                 "hasbladeexceptions"},
    "threatbladeexception_data": {"objid", "checkpointobjid", "name", "threatbladetype"},
    "threatexceptionsgroup_data": {"objid", "checkpointobjid", "name", "attachedprofile", "attachmentmode",
                                  "globalexceptiongroup"},
    **{f"ct_threat_exception_rule_{name}_data": {"owner_id", field} for name, field in (
        ("src_field_srcs", "srcs"), ("dst_field_dsts", "dsts"), ("svc_field_svcs", "svcs"),
        ("scope_field_scope", "scope"),
    )},
    "threatexceptionrule_installontargets_data": {"threatexceptionrule_objid", "installontargets"},
    "mobileprofilerule_data": {"objid", "checkpointobjid", "name", "type", "condition", "implied", "mobileprofile",
                               "usergroups", "num"},
    "mobileapplicationsrule_data": {"objid", "checkpointobjid", "name", "applications", "usergroups",
                                     "installontargets", "num"},
    "policylayersrelation_data": {"objid", "checkpointobjid", "name", "layerid", "parentlayerid", "entrancesinparentlayer"},
})
_COUNT_ONLY = {"dleconvertedobject_data"}
_JSON_REFS = frozenset(("srcs", "dsts", "svcs", "applications", "datatypes", "vpn", "timeobjects", "installontargets", "installationtargets"))
_SECURITY_JSON_REFS = frozenset(("services", "sitecategories", "blades", "usergroups"))
_JSON_TABLES = frozenset(("accessctrlrule_data", "policypackage_data", "impliedrule_data", "tlsrule_data",
                          "mobileprofilerule_data", "mobileapplicationsrule_data"))
_ACTIONS = frozenset(("accept", "drop", "reject", "encrypt", "inspect", "ask", "inform", "bypass"))


_COPY_ESCAPES = {98: b"\b", 102: b"\f", 110: b"\n", 114: b"\r", 116: b"\t", 118: b"\v"}
_CONTROL_CHAR = re.compile(r"[\x00-\x1f]")
_JSON_FIELDS = _JSON_REFS | _SECURITY_JSON_REFS
_ENUM_FIELDS = frozenset({"type", "condition", "implied", "impliedposition", "entrancesinparentlayer",
                          "sourcefieldspath", "sourceobjectclassname"})


def _copy_text(raw: bytes) -> str | None:
    if not NATIVE:
        return _copy_text_python(raw)
    try:
        return NATIVE.copy_text(raw)
    except UnicodeDecodeError:
        raise
    except ValueError as exc:
        raise CollectionError("Malformed Check Point COPY escape.") from exc


def _copy_text_python(raw: bytes) -> str | None:
    """Decode COPY escapes, copying contiguous literal bytes in C."""
    if raw == b"\\N":
        return None
    slash = raw.find(b"\\")
    if slash < 0:
        return raw.decode("utf-8", errors="strict")
    output = bytearray()
    start = 0
    n = len(raw)
    while slash >= 0:
        output.extend(raw[start:slash])
        i = slash + 1
        if i == n:
            raise CollectionError("Malformed Check Point COPY escape.")
        value = raw[i]
        i += 1
        if 48 <= value <= 55:
            end = i
            while end < min(i + 2, n) and 48 <= raw[end] <= 55:
                end += 1
            output.append(int(raw[i - 1:end], 8) & 255)
            i = end
        elif value == 120 and i < n and raw[i] in b"0123456789abcdefABCDEF":
            end = i + 1
            if end < n and raw[end] in b"0123456789abcdefABCDEF":
                end += 1
            output.append(int(raw[i:end], 16))
            i = end
        else:
            replacement = _COPY_ESCAPES.get(value)
            if replacement is None:
                output.append(value)
            else:
                output.extend(replacement)
        start = i
        slash = raw.find(b"\\", start)
    output.extend(raw[start:])
    return output.decode("utf-8", errors="strict")


def _compact(field: str, raw: bytes, *, retain_fwset: bool = False, json_refs: bool = True):
    if field == "fwset":
        if not retain_fwset or raw == b"\\N" or len(raw) > 1024**2:
            return None
        return _copy_text(raw)
    if field == "installationtargets" and raw.isdigit() and len(raw) <= 12:
        # The native package target mode can be an integer, not a reference list.
        return raw.decode("ascii")
    if json_refs and field in _JSON_FIELDS:
        # Retain only UUID occurrences, not opaque JSON strings or values.
        if len(raw) > 1024**2:
            raise CollectionError("Check Point rule reference field exceeds the size limit.")
        value = _copy_text(raw)
        if value is None:
            return None
        try:
            decoded = json.loads(value)
        except (ValueError, RecursionError):
            return None
        refs = []

        def collect(node, depth=0):
            if depth > 8:
                return False
            if isinstance(node, str):
                uid = node[1:-1] if node.startswith("{") and node.endswith("}") else node
                if not _UUID.fullmatch(uid):
                    return False
                refs.append(uid.lower())
                if len(refs) > MAX_REFERENCES:
                    raise CollectionError("Check Point rule contains too many reference occurrences.")
                return True
            if not isinstance(node, list):
                return False
            # CPM serializes some lists and UUIDs with Java type markers.
            # Only a leading class name is accepted as metadata.
            items = node[1:] if node and isinstance(node[0], str) and _CLASS_NAME.fullmatch(node[0]) else node
            return all(collect(item, depth + 1) for item in items)

        return refs if isinstance(decoded, list) and collect(decoded) else None
    if len(raw) > 4096:
        # Names or other non-reference fields outside the profile are omitted.
        return None
    value = _copy_text(raw)
    if value is None:
        return None
    if field in _ENUM_FIELDS:
        return value if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", value) else None
    if field == "comments":
        value = sanitize_raw_text(value)
    if _UUID.fullmatch(value):
        return value.lower()
    return value if len(value) <= 512 and not _CONTROL_CHAR.search(value) else None


def _schema_coverage_row(name: str, raw_columns: bytes, wanted: set[str]) -> dict | None:
    """Retain schema identifiers only. Column contents are never inspected here."""
    column_count = raw_columns.count(b",") + 1
    if column_count > 512 or len(raw_columns) > 64 * 1024:
        columns = []
        skipped_count = column_count
        uninspected = column_count
    else:
        columns = [col.strip().strip('"') for col in raw_columns.decode("ascii", "replace").split(",")]
        columns = [col for col in columns if col not in wanted]
        skipped_count = len(columns)
        uninspected = 0
    if not skipped_count:
        return None
    sensitive = sum(bool(_SENSITIVE_COLUMN.search(col)) for col in columns)
    safe = [col for col in columns if _SCHEMA_NAME.fullmatch(col) and not _SENSITIVE_COLUMN.search(col)]
    if name in _METADATA_TABLES or name in _COUNT_ONLY:
        classification = "metadata"
    elif "auditlog" in name or name.endswith("audit"):
        classification = "audit-log"
    elif name.startswith("dbindex") or name.endswith("_internal_search_data") or name.startswith("linkschema"):
        classification = "internal-index"
    elif "permission" in name or name.startswith(("osrole_", "securityprofile_")):
        classification = "rbac-metadata"
    elif name.endswith("settings_data") or "settings" in name:
        classification = "settings-candidate"
    elif name in _FIELDS or name in _CONFIG_CANDIDATE_TABLES:
        classification = "configuration-candidate"
    else:
        classification = "unclassified"
    safe_name = bool(_SCHEMA_NAME.fullmatch(name) and not _SENSITIVE_COLUMN.search(name))
    return {"type": "backup-cpm-skipped-schema", "name": name if safe_name else "unreported-table",
            "table_name_redacted": not safe_name, "classification": classification,
            "table_skipped": name not in _FIELDS and name not in _COUNT_ONLY,
            "skipped_column_count": skipped_count, "sensitive_column_count": sensitive,
            "uninspected_column_count": uninspected,
            "skipped_columns": safe[:MAX_SCHEMA_COLUMN_NAMES],
            "omitted_column_names": skipped_count - len(safe[:MAX_SCHEMA_COLUMN_NAMES]),
            "rows": 0, "semantics": "schema-identifiers-and-counts-only"}


def _compact_delegated(field, raw):
    return _compact(field, raw, json_refs=True)


def _selected_copy_cells(line: bytes, column_count: int, wanted: set[int]):
    """Avoid copying large unneeded COPY fields; validate every delimiter."""
    if len(line) <= 64 * 1024:
        cells = line.split(b"\t")
        if len(cells) != column_count:
            raise CollectionError("Malformed Check Point COPY row.")
        return cells
    cells = {}
    start = 0
    for index in range(column_count):
        end = line.find(b"\t", start)
        if index == column_count - 1:
            if end != -1:
                raise CollectionError("Malformed Check Point COPY row.")
            end = len(line)
        elif end == -1:
            raise CollectionError("Malformed Check Point COPY row.")
        if index in wanted:
            cells[index] = line[start:end]
        start = end + 1
    return cells


def _scan(stream: BinaryIO, *, include_fwset: bool = False, coverage: dict | None = None,
          prune_historical: bool = False):
    rows = defaultdict(list)
    totals = Counter()
    buckets = defaultdict(Counter)
    seen = set()
    selected = None
    in_copy = False
    current_db: str | None = None
    columns = []
    indexes = []
    wanted_positions = set()
    json_table = False
    count_only = False
    deref_meta: tuple[int, int, int] | None = None
    expanded = 0
    retained = 0
    count = 0
    schema_row = None
    native_batch = getattr(NATIVE, "compact_copy_rows", None)
    batch = []
    batch_bytes = 0
    native_plan = []
    versions = None
    # Preserve the metadata used by revision counts and excluded-definition evidence.
    historical_fields = _REV | {"editingsession", "objid", "checkpointobjid"}

    # Per-scan pool only; never intern customer data for the process lifetime.
    domain_pool: dict[str, str] = {}

    def prune(row):
        excluded = (row.get("deleted") != "f"
                    or row.get("dlesession") not in ("0", "-1")
                    or row.get("editingsession") not in (None, "0", "-1", "{0}", "{-1}"))
        if excluded or (versions is not None and _revision_state(row, versions) != "candidate"):
            # All fields have already been decoded and charged against the
            # original retention budget. Keep metadata used by all revision modes.
            return {key: value for key, value in row.items() if key in historical_fields}
        return row

    def store(row):
        domain = row.get("domainid")
        if isinstance(domain, str):
            if len(domain_pool) < 4096:
                row["domainid"] = domain_pool.setdefault(domain, domain)
            elif domain in domain_pool:
                row["domainid"] = domain_pool[domain]
        if count_only:
            buckets[selected][tuple(row.get(field) for field in _REVISION_BUCKET_FIELDS)] += 1
        else:
            if prune_historical and selected not in {"domainversion", "linkschema"} | _UNVERSIONED_EVIDENCE_TABLES:
                row = prune(row)
            rows[selected].append(row)

    def flush():
        nonlocal retained, batch_bytes
        if not batch:
            return
        try:
            compacted, charge = native_batch(batch, native_plan, len(columns), deref_meta,
                                             MAX_RETAINED_BYTES - retained, _compact_delegated)
        except UnicodeDecodeError:
            raise
        except ValueError as exc:
            raise CollectionError(str(exc)) from exc
        retained += charge
        for row in compacted:
            store(row)
        batch.clear()
        batch_bytes = 0

    if coverage is not None:
        coverage.update({"tables": [], "table_blocks": 0, "skipped_table_blocks": 0, "skipped_columns": 0,
                         "sensitive_columns": 0, "column_names_retained": 0, "omitted_table_blocks": 0,
                         "omitted_rows": 0, "empty_skipped_schema_blocks": 0, "unparsed_copy_blocks": 0,
                         "unparsed_copy_rows": 0})
    while raw := stream.readline(MAX_LINE_BYTES + 1):
        expanded += len(raw)
        if len(raw) > MAX_LINE_BYTES or expanded > MAX_SQL_BYTES:
            raise CollectionError("Check Point management dump exceeds parsing limits.")
        line = raw.rstrip(b"\r\n")
        if in_copy:
            if line == b"\\.":
                flush()
                if prune_historical and selected == "domainversion":
                    versions = _domain_versions(rows)
                    # Dumps need not place domainversion before object tables.
                    for table, earlier in rows.items():
                        if table not in {"domainversion", "linkschema"} | _UNVERSIONED_EVIDENCE_TABLES:
                            for i, row in enumerate(earlier):
                                earlier[i] = prune(row)
                in_copy = False
                selected = None
                deref_meta = None
                if schema_row is not None:
                    if not schema_row["rows"]:
                        coverage["empty_skipped_schema_blocks"] += 1
                    else:
                        coverage["skipped_table_blocks"] += int(schema_row["table_skipped"])
                        coverage["skipped_columns"] += schema_row["skipped_column_count"]
                        coverage["sensitive_columns"] += schema_row["sensitive_column_count"]
                        if len(coverage["tables"]) < MAX_SCHEMA_TABLE_BLOCKS:
                            available = MAX_SCHEMA_COLUMN_NAMES_TOTAL - coverage["column_names_retained"]
                            names = schema_row["skipped_columns"][:available]
                            schema_row["skipped_columns"] = names
                            schema_row["omitted_column_names"] = schema_row["skipped_column_count"] - len(names)
                            coverage["column_names_retained"] += len(names)
                            coverage["tables"].append(schema_row)
                        else:
                            coverage["omitted_table_blocks"] += 1
                            coverage["omitted_rows"] += schema_row["rows"]
                schema_row = None
            else:
                if schema_row is not None:
                    schema_row["rows"] += 1
                    if schema_row.get("column_count_unknown"):
                        coverage["unparsed_copy_rows"] += 1
            if in_copy and selected:
                count += 1
                if count > MAX_ROWS:
                    raise CollectionError("Check Point management dump has too many selected rows.")
                totals[selected] += 1
                if native_batch is not None and len(columns) <= 512:
                    if batch and batch_bytes + len(line) > _COPY_BATCH_BYTES:
                        flush()
                    batch.append(line)
                    batch_bytes += len(line)
                    if len(batch) >= _COPY_BATCH_ROWS or batch_bytes >= _COPY_BATCH_BYTES:
                        flush()
                    continue
                cells = _selected_copy_cells(line, len(columns), wanted_positions)
                retain_fwset = False
                if include_fwset and deref_meta is not None:
                    i_del, i_sess, i_tbl = deref_meta
                    retain_fwset = (
                        cells[i_del] == b"f"
                        and cells[i_sess] in (b"0", b"-1")
                        and cells[i_tbl] in _FWSET_TABLES
                    )
                # The column plan fixes the retention accounting mode once per COPY block.
                retained += sum(len(cells[i]) if mode == 1 or (mode == 2 and retain_fwset)
                                else (0 if mode == 2 else min(len(cells[i]), 4096))
                                for i, _, mode in indexes)
                if retained > MAX_RETAINED_BYTES:
                    raise CollectionError("Check Point management evidence exceeds memory limits.")
                row = {
                    field: _compact(field, cells[i], retain_fwset=retain_fwset, json_refs=json_table)
                    for i, field, _ in indexes
                }
                store(row)
            continue
        if line.startswith(b"\\connect "):
            current_db = line.split(None, 1)[1].decode("utf-8", "replace")
            continue
        if line.startswith(b"COPY ") and line.endswith(b" FROM stdin;"):
            in_copy = True
            if current_db not in (None, "cpm"):
                selected = None
                continue
            match = _COPY.fullmatch(line)
            if match is None:
                if coverage is not None:
                    coverage["table_blocks"] += 1
                    coverage["unparsed_copy_blocks"] += 1
                    schema_row = {"type": "backup-cpm-skipped-schema", "name": "unparsed-copy-schema",
                                  "table_name_redacted": True, "classification": "unclassified", "table_skipped": True,
                                  "skipped_column_count": 0, "sensitive_column_count": 0, "uninspected_column_count": 0,
                                  "skipped_columns": [], "omitted_column_names": 0, "column_count_unknown": True,
                                  "schema_kind": "quoted-identifier" if b'"' in line.split(b" (", 1)[0] else "unrecognized",
                                  "rows": 0, "semantics": "row-count-only"}
                continue
            name = match[1].decode("ascii")
            if coverage is not None:
                coverage["table_blocks"] += 1
                wanted_schema = set()
                if name in _FIELDS or name in _COUNT_ONLY:
                    wanted_schema = _FIELDS.get(name, set()) | {"editingsession", "opid"}
                    wanted_schema |= ({"domainid", "currentversion"} if name == "domainversion" else
                                      {"objid"} if name == "linkschema" or name in _UNVERSIONED_EVIDENCE_TABLES else _REV)
                if not include_fwset:
                    wanted_schema -= {"fwset"}
                schema_row = _schema_coverage_row(name, match[2], wanted_schema)
            if name not in _FIELDS and name not in _COUNT_ONLY:
                continue
            if name in seen:
                raise CollectionError("Duplicate Check Point COPY table.")
            seen.add(name)
            selected = name
            columns = [col.strip().strip('"') for col in match[2].decode("ascii").split(",")]
            required = ({"domainid", "currentversion"} if name == "domainversion" else
                        {"objid"} if name == "linkschema" or name in _UNVERSIONED_EVIDENCE_TABLES else _REV)
            if len(columns) != len(set(columns)) or not required.issubset(columns):
                raise CollectionError("Unsupported Check Point COPY schema.")
            wanted = _FIELDS.get(name, set()) | required | {"editingsession", "opid"}
            if not include_fwset:
                wanted = wanted - {"fwset"}
            json_table = selected in _JSON_TABLES
            count_only = selected in _COUNT_ONLY
            indexes = [(i, col, 2 if col == "fwset" else 1 if json_table and col in _JSON_FIELDS else 0)
                       for i, col in enumerate(columns) if col in wanted]
            native_plan = [(i, field, mode if mode else 3 if field in _ENUM_FIELDS else 4 if field == "comments" else 0)
                           for i, field, mode in indexes]
            if name == "dleobjectderef_data" and include_fwset and "cpmitable" in columns:
                deref_meta = (
                    columns.index("deleted"),
                    columns.index("dlesession"),
                    columns.index("cpmitable"),
                )
            else:
                deref_meta = None
            wanted_positions = {index for index, _, _ in indexes}
            if deref_meta is not None:
                wanted_positions.update(deref_meta)
            totals[name] = 0
    if in_copy:
        raise CollectionError("Truncated Check Point COPY block.")
    if not {"domainversion", "accessctrlrule_data", "dleobjectderef_data"} <= seen:
        raise CollectionError("Unsupported Check Point management dump profile.")
    return rows, totals, buckets


def _revision_flags(row, versions):
    """Return strict state, inclusive candidate and candidate without editing filter."""
    deleted = row.get("deleted")
    if deleted == "t":
        return "deleted", False, False, "deleted"
    if deleted != "f":
        return "invalid", False, False, "invalid"
    if row.get("dlesession") not in ("0", "-1"):
        return "unpublished", False, False, "unpublished"
    editing_ok = row.get("editingsession") in (None, "0", "-1", "{0}", "{-1}")
    try:
        version = versions[row["domainid"]]
        start, end = int(row["fromversion"]), int(row["toversion"])
    except (KeyError, ValueError, TypeError):
        return ("invalid" if editing_ok else "unpublished"), False, False, "invalid"
    if start > end:
        return ("invalid" if editing_ok else "unpublished"), False, False, "invalid"
    exclusive = start <= version < end
    inclusive = start <= version <= end
    window_state = "candidate" if exclusive else "historical"
    return (window_state if editing_ok else "unpublished"), editing_ok and inclusive, exclusive, window_state


def _revision_state(row, versions, *, inclusive=False, compare_without_editing=False):
    state, inclusive_candidate, _, window_state = _revision_flags(row, versions)
    if compare_without_editing:
        if inclusive:
            # Preserve the public helper's combined diagnostic mode.
            copy = dict(row, editingsession=None)
            return _revision_state(copy, versions, inclusive=True)
        return window_state
    return "candidate" if inclusive and inclusive_candidate else state


def _revision(row, versions, *, inclusive=False):
    return _revision_state(row, versions, inclusive=inclusive) == "candidate"


def _index(rows, key):
    result = defaultdict(list)
    for row in rows:
        value = row.get(key)
        if isinstance(value, str) and _UUID.fullmatch(value):
            result[value].append(row)
    return result


def _record(kind, row, **extra):
    return {
        "type": "backup-candidate-" + kind,
        "name": row.get("name") or row.get("objid") or kind,
        "uid": row.get("objid"),
        "revision_semantics": "unverified-exclusive-window",
        **{key: value for key, value in row.items()
           if key not in (_REV - {"domainid"}) | {"editingsession", "opid"}},
        **extra,
    }


def _domain_versions(rows):
    versions = {}
    for row in rows["domainversion"]:
        domain = row.get("domainid")
        try:
            version = int(row["currentversion"])
        except (KeyError, ValueError, TypeError) as exc:
            raise CollectionError("Invalid Check Point domain revision.") from exc
        if not domain or not _UUID.fullmatch(domain) or domain in versions:
            raise CollectionError("Missing or duplicate Check Point domain revision.")
        versions[domain] = version
    if not versions:
        raise CollectionError("Check Point domain revisions are unavailable.")
    return versions


def _select_revisions(rows, totals, buckets):
    versions = _domain_versions(rows)
    active = {}
    summary = []
    for table, total in sorted(totals.items()):
        if table == "domainversion":
            continue
        if table == "linkschema" or table in _UNVERSIONED_EVIDENCE_TABLES:
            # These metadata/state tables have no revision columns in the supported dump.
            identities = Counter(row.get("objid") for row in rows[table] if row.get("objid"))
            active[table] = [row for row in rows[table] if identities.get(row.get("objid")) == 1]
            summary.append({"type": "backup-candidate-table-count", "name": table, "total_rows": total,
                            "selected_candidate_rows": len(active[table]), "revision_semantics": "unversioned-schema"})
            continue
        if table in _COUNT_ONLY:
            counts = buckets[table]
            exclusive = inclusive = without_editing = 0
            for values, n in counts.items():
                state, incl, loose, _ = _revision_flags(dict(zip(_REVISION_BUCKET_FIELDS, values)), versions)
                exclusive += n * (state == "candidate")
                inclusive += n * incl
                without_editing += n * loose
        else:
            states = Counter()
            candidates = []
            identities = Counter()
            inclusive_ids = Counter()
            inclusive = without_editing = 0
            for row in rows[table]:
                state, incl, loose, _ = _revision_flags(row, versions)
                states[state] += 1
                uid = row.get("objid")
                key = (row.get("domainid"), uid)
                if state == "candidate":
                    candidates.append(row)
                    if uid:
                        identities[key] += 1
                if incl:
                    inclusive += 1
                    if uid:
                        inclusive_ids[key] += 1
                without_editing += loose
            # Keep the exclusive-window candidate for partial reporting. Record
            # boundary overlaps separately until the endpoint convention is verified.
            conflicts = {key for key, count in identities.items() if count > 1}
            boundary_conflicts = {key for key in identities if identities[key] == 1 and inclusive_ids[key] > 1}
            active[table] = [row for row in candidates
                             if (row.get("domainid"), row.get("objid")) not in conflicts]
            exclusive = len(candidates)
            if conflicts:
                summary.extend({
                    "type": "backup-revision-conflict", "name": table,
                    "domainid": domain, "uid": uid, "candidate_rows": identities[(domain, uid)],
                    "inclusive_candidate_rows": inclusive_ids[(domain, uid)],
                    "revision_semantics": "unverified-exclusive-window",
                } for domain, uid in sorted(conflicts))
        summary.append({
            "type": "backup-candidate-table-count", "name": table, "total_rows": total,
            "exclusive_candidate_rows": exclusive, "inclusive_candidate_rows": inclusive,
            "candidate_rows_without_editing_filter": without_editing,
            "editing_filter_excluded_candidate_rows": without_editing - exclusive,
            "revision_semantics": "unverified-exclusive-window",
            **({"revision_states": dict(states), "conflicting_identities": len(conflicts)}
               | {"boundary_conflicting_identities": len(boundary_conflicts),
                  "selected_candidate_rows": len(active[table])} if table not in _COUNT_ONLY else {}),
        })
    return active, summary


def _reference_definition_evidence(rows, active):
    """Explain same-scope address definition gaps without promoting excluded rows."""
    references = Counter()
    for rule in active.get("accessctrlrule_data", ()):
        for field in ("srcs", "dsts"):
            values = rule.get(field)
            if isinstance(values, list):
                for uid in values:
                    if isinstance(uid, str) and _UUID.fullmatch(uid):
                        references[(rule.get("domainid"), uid)] += 1
    if not references:
        return []
    selected = defaultdict(list)
    for row in active.get("dleobjectderef_data", ()):
        for uid in {row.get("objid"), row.get("checkpointobjid")} - {None}:
            key = (row.get("domainid"), uid)
            if key in references:
                selected[key].append(row)
    # Only known same-domain identities referenced by selected rules are tracked.
    network = {(row.get("domainid"), row.get("objid")): row
               for row in active.get("dbindexnetworkobject_data", ())
               if (row.get("domainid"), row.get("objid")) in references}
    versions = {row["domainid"]: int(row["currentversion"]) for row in rows["domainversion"]}
    excluded = defaultdict(Counter)
    for row in rows.get("dleobjectderef_data", ()):
        keys = {(row.get("domainid"), uid)
                for uid in {row.get("objid"), row.get("checkpointobjid")} - {None}}
        for key in keys:
            if key not in references or selected.get(key):
                continue
            state = _revision_state(row, versions)
            if state == "unpublished":
                if row.get("dlesession") not in ("0", "-1"):
                    state = "session-excluded"
                else:
                    state = "editing-excluded"
            excluded[key][state] += 1
    result = []
    for key, count in references.items():
        domain, uid = key
        candidates = selected.get(key, ())
        unclassified = candidates and all(not row.get("cpmitable") or not row.get("cpmitype")
                                         for row in candidates)
        if not unclassified and (candidates or not excluded.get(key)):
            continue
        evidence = {"type": "backup-reference-definition-evidence",
                    "name": "Referenced address definition", "uid": uid, "domainid": domain,
                    "reference_occurrences": count,
                    "reason": "candidate-classification-unavailable" if unclassified else "definition-not-selected",
                    "selected_definition_count": len(candidates),
                    "excluded_revision_states": dict(excluded.get(key, {})),
                    "candidate_network_index": key in network,
                    "semantics": "candidate-evidence-not-a-resolved-definition"}
        source_class = network.get(key, {}).get("cpmitype")
        if isinstance(source_class, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", source_class):
            evidence["candidate_network_class"] = source_class
        result.append(evidence)
        if len(result) >= 2048:
            result.append({"type": "backup-reference-definition-evidence-overflow",
                           "name": "Referenced address definition limit",
                           "semantics": "additional-candidate-evidence-withheld"})
            break
    return result


def read_management_bundle(stream: BinaryIO) -> tuple[list[dict], list[dict]]:
    """Scan a Check Point CPM dump once and return (table_summary, management_responses)."""
    coverage = {}
    rows, totals, buckets = _scan(stream, include_fwset=True, coverage=coverage, prune_historical=True)
    active, summary = _select_revisions(rows, totals, buckets)
    summary.extend(_reference_definition_evidence(rows, active))
    # Selected dictionaries are shared with active; release historical rows
    # and duplicate list references before constructing the management model.
    rows.clear()
    buckets.clear()
    summary.append({"type": "backup-cpm-schema-coverage", "name": "cpm",
                    "counts": {key: value for key, value in coverage.items() if key != "tables"},
                    "semantics": "schema-identifiers-and-counts-only"})
    summary.extend(coverage["tables"])
    # These normalized tables have explicit attributes but do not establish
    # that a gateway owner is a reported gateway (it may be a host).
    # Keep bounded source records without merging into managed interfaces.
    for table in ("gatewaynetwork_data", "networkinterface_data",
                  "networktopologysettings_data", "networkantispoofingsettings_data"):
        for row in active.get(table, ()):
            if len(summary) >= MAX_INVENTORY:
                raise CollectionError("Check Point candidate inventory exceeds the record limit.")
            summary.append({
                "type": "backup-candidate-interface-record",
                "name": row.get("name") or table, "uid": row.get("objid"),
                "domainid": row.get("domainid"), "source_table": table,
                "semantics": "candidate-fields-not-verified-interface-ownership",
                "source_fields": {key: value for key, value in row.items()
                                  if key in _FIELDS[table] - {"objid", "checkpointobjid", "name"}
                                  and value is not None},
            })
    placements = defaultdict(list)
    owners = {(row.get("domainid"), row.get("objid")): (table, row.get("name"))
              for table in ("impliedrulebase_data", "mobileapplicationsrulebase_data", "mobileprofilerulebase_data",
                            "tlsinspectionrulebase_data", "threatrulebase_data", "natrulebase_data",
                            "natsharedsection_data", "accessctrlrulebase_data")
              for row in active.get(table, ()) if row.get("objid")}
    for placement in active.get("rulebaseentitylocalinstance_data", ()):
        if placement.get("entity"):
            evidence = {
                key: placement.get(key) for key in (
                    "objid", "owner", "parenteli", "parententity", "position_", "enabled", "effectivelyenabled"
                )
            }
            owner = owners.get((placement.get("domainid"), placement.get("owner")))
            if owner:
                evidence["owner_table"], evidence["owner_name"] = owner
            placements[(placement.get("domainid"), placement["entity"])].append(evidence)
    for table in sorted(_SECURITY_INVENTORY):
        for row in active.get(table, ()):
            fields = {key: value for key, value in row.items()
                      if key in _FIELDS[table] - {"objid", "checkpointobjid", "name"} and value is not None}
            summary.append({
                "type": "backup-candidate-security-record", "name": row.get("name") or row.get("objid") or table,
                "uid": row.get("objid"), "checkpoint_uid": row.get("checkpointobjid"),
                "domainid": row.get("domainid"), "source_table": table,
                "semantics": "unverified",
                "source_fields": fields,
                "placement_candidates": placements.get((row.get("domainid"), row.get("objid")), []),
            })
    if len(summary) > MAX_INVENTORY:
        raise CollectionError("Check Point candidate inventory exceeds the record limit.")
    _append_state_and_metadata_evidence(active, summary)
    if len(summary) > MAX_INVENTORY:
        raise CollectionError("Check Point candidate inventory exceeds the record limit.")
    responses = build_management_responses(active, diagnostics=summary)
    if len(summary) > MAX_INVENTORY:
        raise CollectionError("Check Point candidate inventory exceeds the record limit.")
    return summary, responses


def _append_state_and_metadata_evidence(active: dict[str, list[dict]], summary: list[dict]) -> None:
    """Append safe, bounded publish/install/tag/folder evidence without secrets or PII."""
    # Domain publish state summary from domainworksession (unversioned state table).
    ws_by_domain: dict[str, dict] = {}
    for row in active.get("domainworksession", ()):
        dom = row.get("domainid") or "unknown"
        entry = ws_by_domain.setdefault(dom, {
            "total_sessions": 0, "published_sessions": 0, "in_work_sessions": 0,
            "latest_publish_number": None, "latest_publish_time": None,
        })
        entry["total_sessions"] += 1
        if str(row.get("state") or "").upper() == "PUBLISHED":
            entry["published_sessions"] += 1
        if row.get("inwork") == "t":
            entry["in_work_sessions"] += 1
        pub_num = row.get("publishnumber")
        if isinstance(pub_num, str) and pub_num.isdigit():
            val = int(pub_num)
            if entry["latest_publish_number"] is None or val > entry["latest_publish_number"]:
                entry["latest_publish_number"] = val
        pub_time = row.get("publishtime")
        if isinstance(pub_time, str) and pub_time:
            if entry["latest_publish_time"] is None or pub_time > entry["latest_publish_time"]:
                entry["latest_publish_time"] = pub_time
    for dom, stats in sorted(ws_by_domain.items()):
        if len(summary) >= MAX_INVENTORY:
            break
        summary.append({
            "type": "backup-domain-publish-evidence",
            "name": dom,
            "domainid": dom,
            "counts": stats,
            "semantics": "unversioned-session-state-not-effective-policy",
        })

    # Policy installation evidence summary (no initiating user names retained).
    install_rows = active.get("installstatus", ())
    install_responses = active.get("installpolicyresponse", ())
    if (install_rows or install_responses) and len(summary) < MAX_INVENTORY:
        by_target = Counter()
        latest_date = None
        for row in install_rows:
            if target := row.get("target"):
                by_target[str(target)] += 1
            dt = row.get("installdate")
            if isinstance(dt, str) and dt and (latest_date is None or dt > latest_date):
                latest_date = dt
        by_status = Counter(str(r.get("statuscode")) for r in install_responses if r.get("statuscode") is not None)
        summary.append({
            "type": "backup-install-status-evidence",
            "name": "cpm-install-evidence",
            "counts": {
                "installstatus_rows": len(install_rows),
                "installpolicyresponse_rows": len(install_responses),
                "unique_targets": len(by_target),
                "latest_install_date": latest_date,
                "status_codes": dict(by_status.most_common(16)),
            },
            "semantics": "historical-install-state-not-verified-running-policy",
        })

    # Tag and folder metadata counts per domain.
    for table, ev_type in (("tag_data", "backup-tag-inventory-evidence"), ("folder_data", "backup-folder-inventory-evidence")):
        rows = active.get(table, ())
        if rows and len(summary) < MAX_INVENTORY:
            by_dom = Counter(row.get("domainid") or "unknown" for row in rows)
            summary.append({
                "type": ev_type,
                "name": table,
                "counts": {"total_rows": len(rows), "by_domain": dict(sorted(by_dom.items()))},
                "semantics": "candidate-metadata-only",
            })


def read_management_inventory(stream: BinaryIO) -> list[dict]:
    coverage = {}
    rows, totals, buckets = _scan(stream, include_fwset=False, coverage=coverage, prune_historical=True)
    active, inventory = _select_revisions(rows, totals, buckets)
    rows.clear()
    buckets.clear()
    inventory.append({"type": "backup-cpm-schema-coverage", "name": "cpm",
                      "counts": {key: value for key, value in coverage.items() if key != "tables"},
                      "semantics": "schema-identifiers-and-counts-only"})
    inventory.extend(coverage["tables"])

    placements = _index(active.get("rulebaseentitylocalinstance_data", []), "entity")
    actions = _index(active.get("rulebaseaction_data", []), "objid")
    derefs = _index(active.get("dleobjectderef_data", []), "objid")
    networks = _index(active.get("dbindexnetworkobject_data", []), "objid")
    nat_refs = {table: _index(active.get(table, []), "owner_id") for table in _NAT}
    referenced = set()

    for table, kind in (
        ("domainbase_data", "domain"), ("policypackage_data", "package"),
        ("accesspolicycontainer_data", "policy-container"), ("accesspolicy_data", "access-policy"),
        ("accessctrlrulebase_data", "access-layer"), ("accessctrlsection_data", "access-section"),
        ("natpolicy_data", "nat-policy"), ("natrulebase_data", "nat-rulebase"),
        ("natsection_data", "nat-section"), ("ct_policy_with_layers_layers_data", "layer-link"),
        ("accessctrlrule_data", "access-rule"), ("natrule_data", "nat-rule"),
    ):
        for row in active.get(table, []):
            uid = row.get("objid")
            domain = row.get("domainid")
            extra = {}
            if kind in ("access-rule", "nat-rule"):
                extra["placement_candidates"] = [
                    {k: v for k, v in item.items() if k not in _REV}
                    for item in placements.get(uid, []) if item.get("domainid") == domain
                ]
            if kind == "access-rule":
                for field in _JSON_REFS:
                    if isinstance(row.get(field), list):
                        referenced.update(row[field])
                action = row.get("ruleactionsetting_action")
                candidates = actions.get(action, [])
                # Cross-domain actions are evidence only, not visibility proof.
                labels = sorted({label.lower() for item in candidates
                                 for label in (item.get("name"), item.get("displayname"))
                                 if isinstance(label, str) and label.lower() in _ACTIONS})
                extra["action_label_candidates"] = labels
            if kind == "nat-rule":
                for relation, field in _NAT.items():
                    values = [item.get(field) for item in nat_refs[relation].get(uid, [])
                              if item.get("domainid") == domain]
                    extra[field + "_candidates"] = values
                    referenced.update(value for value in values if isinstance(value, str) and _UUID.fullmatch(value))
            inventory.append(_record(kind, row, **extra))

    # Only referenced object identity/index evidence, not all 60k+ dereferences.
    for uid in sorted(referenced):
        for row in derefs.get(uid, []):
            same_domain = [item for item in networks.get(uid, [])
                           if item.get("domainid") == row.get("domainid")]
            addresses = [{k: v for k, v in item.items() if k in {"ipaddr", "ipaddr6", "netmask", "netmask6"}}
                         for item in same_domain]
            inventory.append(_record("object", row, address_index_candidates=addresses))
    if len(inventory) > MAX_INVENTORY:
        raise CollectionError("Check Point candidate inventory exceeds the record limit.")
    return inventory
