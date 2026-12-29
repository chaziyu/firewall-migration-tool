"""Read selected local.upDB structured tables as unverified native evidence.

RawBlob, history, credentials and arbitrary SQL are never selected.
"""

from collections import Counter
import ipaddress
import re
import sqlite3

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text

_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_SCALAR = re.compile(r"[A-Za-z0-9_.:/,+ -]{1,128}")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,127}")

# Table suffix, source class, scalar fields, reference fields, record type.
_SPECS = (
    ("host_struct", "host", "ip_address ip_address_ipv6 nat_enabled", "", "object"),
    ("network_struct", "network", "network mask network_ipv6 mask_ipv6 broadcast nat_enabled", "", "object"),
    ("network_group_struct", "group", "", "", "object"),
    ("service_group_struct", "service-group", "type", "", "object"),
    ("dynobj_struct", "dynamic-object", "in_access_rb", "", "object"),
    ("security_zone_struct", "security-zone", "", "", "object"),
    ("host_ckp_struct", "gateway", "ip_address ip_address_ipv6 nat_enabled appi_blade_enabled "
     "data_awareness_blade_enabled https_inspection_enabled urlf_blade_enabled dynamic_ip", "", "object"),
    ("gateway_cluster_struct", "cluster", "ip_address ip_address_ipv6 nat_enabled cluster_mode "
     "cluster_members_num appi_blade_enabled data_awareness_blade_enabled https_inspection_enabled "
     "urlf_blade_enabled", "", "object"),
    ("cluster_member_struct", "cluster-member", "ip_address ip_address_ipv6 nat_enabled is_myown", "parent_uuid", "object"),
    ("tcp_service_struct", "service-tcp", "type dst_port_range_first dst_port_range_last "
     "src_port_range_first src_port_range_last sync_on_cluster has_resource has_inspect_streaming "
     "has_unified_streaming use_delayed_sync delayed_sync_value service_port_type", "protocol_uuid", "object"),
    ("udp_service_struct", "service-udp", "type dst_port_range_first dst_port_range_last "
     "src_port_range_first src_port_range_last delete_on_reply replies replies_from_any_port "
     "sync_on_cluster service_port_type", "protocol_uuid", "object"),
    ("icmp_service_struct", "service-icmp", "type has_detect reload_proof", "protocol_uuid", "object"),
    ("icmpv6_service_struct", "service-icmp6", "type has_detect reload_proof", "protocol_uuid", "object"),
    ("rpc_service_struct", "service-rpc", "port has_detect reload_proof", "protocol_uuid", "object"),
    ("dcerpc_service_struct", "service-dce-rpc", "type has_detect reload_proof", "protocol_uuid", "object"),
    ("tcp_protocol_struct", "tcp-protocol", "handler standard_ports_first standard_ports_last", "", "object"),
    ("udp_protocol_struct", "udp-protocol", "handler standard_ports_first standard_ports_last", "", "object"),
    ("intranet_community_struct", "intranet-community", "id", "", "object"),
    ("sr_community_struct", "remote-access-community", "id", "", "object"),
    ("track_struct", "track", "tracking_type settings_application_level settings_data_level "
     "settings_include_mode settings_override_global_timeout settings_support_any_content settings_timeout", "", "object"),
    ("global_preferences_struct", "global-preferences", "default_recalc_time", "", "object"),
    ("gateway_general_properties_struct", "gateway-general-properties", "disable_online_services_gw_updates "
     "enable_hit_count enable_tcprpc hit_count_rematched_on_connection log_implied_rules", "", "object"),
    ("up_global_general_settings_struct", "global-application-settings", "acct_interval_percent acct_interval_period "
     "appfw_referrer_inspect_on appfw_web_browsing_logging block_session_interval browse_time_enabled "
     "browse_time_max_no_event_interval drop_on_protocol_violation enable_web_browsing_logging "
     "match_any_port_when_block_rule session_grace_period session_interval session_supp_enabled "
     "use_dst_ip_in_session_key use_user_in_session_key web_browsing_logging", "", "object"),
    ("rule_struct", "access-rule", "type disabled rule_num src_src_negate dst_dst_negate srv_app_srv_app_negate "
     "time_time_negate data_type_direction rule_track_settings_alert_type rule_track_settings_enable_accounting "
     "rule_track_settings_enable_firewall_session rule_track_settings_enable_session_suppression "
     "rule_track_settings_log_per_connection rule_track_settings_log_per_session",
     "action_settings_action inline_layer rule_track_settings_track", "rule"),
    ("rulebase_struct", "rulebase", "type id appi_enabled data_awareness_enabled implicit_cleanup_drop "
     "xff_enabled max_num_of_timeobjs", "", "rulebase"),
    ("policy_struct", "policy", "type id next_rb_id", "", "policy"),
)

# Owner and value are UUIDs in these generated list tables. The index is source order.
_LINKS = (
    ("network_group_struct_members", "network_group_struct", "members"),
    ("service_group_struct_members", "service_group_struct", "members"),
    ("gateway_cluster_struct_cluster_members", "gateway_cluster_struct", "members"),
    ("rule_struct_src_srcs", "rule_struct", "source"),
    ("rule_struct_dst_dsts", "rule_struct", "destination"),
    ("rule_struct_srv_app_srv_app", "rule_struct", "services-and-applications"),
    ("rule_struct_time_times", "rule_struct", "time"),
    ("rule_struct_vpn", "rule_struct", "vpn"),
    ("rule_struct_data_type", "rule_struct", "content"),
    ("rulebase_struct_rules", "rulebase_struct", "rules"),
    ("policy_struct_rulebases", "policy_struct", "rulebases"),
)
_VALUE_LINKS = (
    ("policy_struct_required_clobs", "policy_struct", "required_clobs", "integer"),
    ("rulebase_struct_active_clob_type_mask", "rulebase_struct", "active_clob_type_mask", "integer"),
    ("rulebase_struct_required_for_match_clob_type_mask", "rulebase_struct", "required_for_match_clob_type_mask", "integer"),
    ("up_global_general_settings_struct_browse_time_non_viewable_content_type_array",
     "up_global_general_settings_struct", "browse_time_non_viewable_content_type_array", "content-type"),
)
_INTERFACES = (
    ("host_ckp_struct_interfaces_simple_interface", "host_ckp_struct"),
    ("gateway_cluster_struct_interfaces_cluster_interface", "gateway_cluster_struct"),
    ("cluster_member_struct_interfaces_simple_interface", "cluster_member_struct"),
)
_IF_FIELDS = ("value_ifindex", "value_ipaddr", "value_ipaddr6", "value_netmask",
              "value_netmask6", "value_security_zone_uuid")
_GATEWAY_SETTINGS = (
    ("host_ckp_struct_firewall_setting_firewall", "host_ckp_struct",
     ("value_hit_count_fw1_enable", "value_optimize_drops_support")),
    ("gateway_cluster_struct_firewall_setting_firewall", "gateway_cluster_struct",
     ("value_hit_count_fw1_enable", "value_optimize_drops_support")),
    ("host_ckp_struct_identity_aware_blade_identity_aware_blade", "host_ckp_struct",
     ("value_identity_aware_blade_installed", "value_trusted_proxies_group_uuid")),
    ("gateway_cluster_struct_identity_aware_blade_identity_aware_blade", "gateway_cluster_struct",
     ("value_identity_aware_blade_installed", "value_trusted_proxies_group_uuid")),
)


class NativeSQLiteError(ValueError):
    """The database is unsupported, malformed, or exceeds evidence limits."""


def _uid(value):
    if isinstance(value, str):
        if value.startswith("{") and value.endswith("}"):
            value = value[1:-1]
        if _UUID.fullmatch(value):
            return value.lower()
    return None


def _local_id(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,12}", value):
        return value
    return None


def _scalar(value):
    if type(value) is int:
        return value
    if isinstance(value, str) and _SCALAR.fullmatch(value):
        return value
    return None


def _address_literal(value):
    if not isinstance(value, str) or len(value) > 128:
        return None
    if value.lower() == "any":
        return value
    if re.fullmatch(r"[A-Za-z]{1,2}", value):
        return value  # Preserve short native markers without interpreting them.
    try:
        if " - " in value:
            first, last = (ipaddress.ip_address(part.strip()) for part in value.split(" - "))
            return value if first.version == last.version and first <= last else None
        ipaddress.ip_network(value, strict=False)
        return value
    except (ValueError, TypeError):
        return None


def read_native_sqlite(data, budget, reference_budget):
    """Return scoped candidates and counts from a bounded in-memory database."""
    if not data.startswith(b"SQLite format 3\x00"):
        raise NativeSQLiteError("invalid-header")
    db = sqlite3.connect(":memory:")
    try:
        db.deserialize(data)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1024**2)
        db.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 64 * 1024)
        steps = 0

        def progress():
            nonlocal steps
            steps += 1
            return int(steps > 50_000)

        db.set_progress_handler(progress, 1000)
        schema = {}
        for number, (name, sql) in enumerate(db.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table' LIMIT 1025")):
            if number >= 1024:
                raise NativeSQLiteError("schema-limit")
            if (_IDENTIFIER.fullmatch(name) and isinstance(sql, str)
                    and re.match(r"\s*CREATE\s+TABLE\b", sql, re.I)):
                schema[name.lower()] = name
        missing_columns = set()

        def select(suffix, columns):
            name = schema.get(("__SGen_" + suffix).lower())
            if not name:
                return []
            info = {r[1].lower(): r[6] for r in db.execute(f'PRAGMA table_xinfo("{name}")')}
            if info.get(columns[0], 1) != 0:
                return []
            missing_columns.update((suffix, col) for col in columns if info.get(col, 1) != 0)
            quoted = ",".join('"' + col + '"' if info.get(col, 1) == 0 else "NULL" for col in columns)
            rows = db.execute(f'SELECT {quoted} FROM "{name}" LIMIT 100001').fetchall()
            if len(rows) > 100_000:
                raise NativeSQLiteError("row-limit")
            return rows

        records = []
        owners = {}
        counts = Counter()
        for suffix, kind, scalar_text, ref_text, record_kind in _SPECS:
            scalars, refs = scalar_text.split(), ref_text.split()
            columns = ["uuid", "name", *scalars, *refs]
            rows = select(suffix, columns)
            def identity(value):
                return _uid(value) or (_local_id(value) if suffix == "up_global_general_settings_struct" else None)

            identities = Counter(identity(r[0]) for r in rows)
            for row in rows:
                key = identity(row[0])
                if not key or identities[key] != 1:
                    counts["invalid_or_duplicate_identities"] += 1
                    continue
                uid = _uid(row[0])
                if len(records) >= budget:
                    raise NativeSQLiteError("candidate-limit")
                values = dict(zip(columns, row, strict=True))
                name = values["name"]
                name = sanitize_raw_text(name[:256]) if isinstance(name, str) and name else key
                fields = {key: value for key in scalars if (value := _scalar(values[key])) is not None}
                references = {key: [{"uid": value}] for key in refs if (value := _uid(values[key]))}
                record = {
                    "type": f"backup-native-{record_kind}-candidate", "name": name,
                    "name_source": "sqlite-name" if name != key else "uid" if uid else "local-id", "uid": uid,
                    "source_table": "__SGen_" + suffix, "source_class": kind,
                    "source_fields": fields, "reference_candidates": references,
                    "semantics": "native-sqlite-scope-and-revision-unverified",
                }
                if uid is None:
                    record["source_identity"] = {"local_id": key}
                records.append(record)
                owners[(suffix, key)] = record
        # Implied rules in this format use a local integer rule_id and empty UUIDs.
        implied = {}
        implied_columns = ["rule_id", "name", "action", "inspect_func_name", "position", "install",
                           "optimize_drops_support_rule"]
        implied_rows = select("implied_rule_struct", implied_columns)
        id_counts = Counter(row[0] for row in implied_rows if type(row[0]) is int)
        for row in implied_rows:
            local_id, name, *values = row
            if type(local_id) is not int or id_counts[local_id] != 1:
                counts["invalid_or_duplicate_implied_ids"] += 1
                continue
            if len(records) >= budget:
                raise NativeSQLiteError("candidate-limit")
            record = {
                "type": "backup-native-rule-candidate", "uid": None,
                "name": sanitize_raw_text(name[:256]) if isinstance(name, str) and name else str(local_id),
                "name_source": "sqlite-name" if isinstance(name, str) and name else "local-rule-id",
                "source_table": "__SGen_implied_rule_struct", "source_class": "implied-rule",
                "source_identity": {"rule_id": local_id},
                "source_fields": {key: value for key, raw in zip(implied_columns[2:], values, strict=True)
                                  if (value := _scalar(raw)) is not None},
                "reference_candidates": {},
                "semantics": "native-sqlite-scope-and-revision-unverified",
            }
            records.append(record)
            implied[local_id] = record
        if not records:
            raise NativeSQLiteError("unrecognized-schema")

        occurrences = sum(len(v) for row in records for v in row["reference_candidates"].values())
        if occurrences > reference_budget:
            raise NativeSQLiteError("reference-limit")
        for suffix, owner_table, field in _LINKS:
            for owner, index, target in select(suffix, ["object_id", "index", "value"]):
                owner, target = _uid(owner), _uid(target)
                record = owners.get((owner_table, owner))
                if not record or not target or type(index) is not int:
                    counts["unresolved_link_rows"] += 1
                    continue
                occurrences += 1
                if occurrences > reference_budget:
                    raise NativeSQLiteError("reference-limit")
                record["reference_candidates"].setdefault(field, []).append({"uid": target, "source_index": index})
                if suffix == "rulebase_struct_rules":
                    rule = owners.get(("rule_struct", target))
                    if rule:
                        rule.setdefault("placement_candidates", []).append({"rulebase_uid": owner, "source_index": index})
        for suffix, owner_table, field, kind in _VALUE_LINKS:
            for owner, index, value in select(suffix, ["object_id", "index", "value"]):
                owner_id = _uid(owner) or (_local_id(owner) if owner_table == "up_global_general_settings_struct" else None)
                record = owners.get((owner_table, owner_id))
                valid = (type(value) is int if kind == "integer" else
                         isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9_./ -]{1,80}", value)))
                if not record or type(index) is not int or not valid:
                    counts["unresolved_value_links"] += 1
                    continue
                occurrences += 1
                if occurrences > reference_budget:
                    raise NativeSQLiteError("reference-limit")
                record.setdefault("source_values", {}).setdefault(field, []).append(
                    {"value": value, "source_index": index}
                )
        for suffix, field in (("src", "source"), ("src6", "source6"), ("dst", "destination"),
                              ("dst6", "destination6"), ("service", "service")):
            for owner, index, value in select("implied_rule_struct_" + suffix, ["object_id", "index", "value"]):
                record = implied.get(owner) if type(owner) is int else None
                target = _uid(value) if suffix == "service" else _address_literal(value)
                if not record or type(index) is not int or not target:
                    counts["unresolved_implied_links"] += 1
                    continue
                occurrences += 1
                if occurrences > reference_budget:
                    raise NativeSQLiteError("reference-limit")
                if suffix == "service":
                    record["reference_candidates"].setdefault(field, []).append({"uid": target, "source_index": index})
                else:
                    record.setdefault("source_values", {}).setdefault(field, []).append(
                        {"value": target, "source_index": index}
                    )
        # Follow explicit inline-layer links as well as the policy's root layer.
        # Paths remain local to this database and are not verified policy ownership.
        def walk_layer(policy_uid, base_uid, root_index, parents, visited):
            nonlocal occurrences
            if base_uid in visited or len(visited) >= 32:
                counts["cyclic_or_depth_limited_paths"] += 1
                return
            base = owners.get(("rulebase_struct", base_uid))
            if not base:
                counts["unresolved_rulebases"] += 1
                return
            for rule_ref in base["reference_candidates"].get("rules", ()):
                rule = owners.get(("rule_struct", rule_ref["uid"]))
                if not rule:
                    counts["unresolved_rules"] += 1
                    continue
                occurrences += 1
                if occurrences > reference_budget:
                    raise NativeSQLiteError("reference-limit")
                path = {"policy_uid": policy_uid, "rulebase_uid": base_uid,
                        "rulebase_index": root_index, "rule_index": rule_ref["source_index"]}
                if parents:
                    path["parent_rule_uids"] = list(parents)
                rule.setdefault("policy_placement_candidates", []).append(path)
                for inline in rule["reference_candidates"].get("inline_layer", ()):
                    walk_layer(policy_uid, inline["uid"], root_index,
                               (*parents, rule_ref["uid"]), visited | {base_uid})

        for (table, policy_uid), policy in owners.items():
            if table == "policy_struct":
                for base_ref in policy["reference_candidates"].get("rulebases", ()):
                    walk_layer(policy_uid, base_ref["uid"], base_ref["source_index"], (), set())
        for suffix, owner_table in _INTERFACES:
            for row in select(suffix, ["object_id", "index", *_IF_FIELDS]):
                owner, index, *values = row
                record = owners.get((owner_table, _uid(owner)))
                if not record or type(index) is not int:
                    counts["unresolved_interface_rows"] += 1
                    continue
                occurrences += 1
                if occurrences > reference_budget:
                    raise NativeSQLiteError("reference-limit")
                fields = {}
                for key, value in zip(_IF_FIELDS, values, strict=True):
                    if key.endswith("_uuid"):
                        if uid := _uid(value):
                            fields[key] = {"uid": uid}
                    elif (scalar := _scalar(value)) is not None:
                        fields[key] = scalar
                record.setdefault("interface_candidates", []).append({"source_index": index, "fields": fields})
        for suffix, owner_table, columns in _GATEWAY_SETTINGS:
            for owner, index, *values in select(suffix, ["object_id", "index", *columns]):
                record = owners.get((owner_table, _uid(owner)))
                if not record or type(index) is not int:
                    counts["unresolved_gateway_settings"] += 1
                    continue
                occurrences += 1
                if occurrences > reference_budget:
                    raise NativeSQLiteError("reference-limit")
                fields = {}
                for key, value in zip(columns, values, strict=True):
                    if key.endswith("_uuid"):
                        if uid := _uid(value):
                            fields[key] = {"uid": uid}
                    elif (scalar := _scalar(value)) is not None:
                        fields[key] = scalar
                record.setdefault("setting_candidates", []).append({
                    "source_table": "__SGen_" + suffix, "source_index": index, "fields": fields,
                })
        for record in records:
            for values in record["reference_candidates"].values():
                values.sort(key=lambda ref: ref.get("source_index", -1))
                indexes = [ref["source_index"] for ref in values if "source_index" in ref]
                if len(indexes) != len(set(indexes)):
                    record["ambiguous_reference_order"] = True
            if "interface_candidates" in record:
                record["interface_candidates"].sort(key=lambda item: item["source_index"])
            for values in record.get("source_values", {}).values():
                values.sort(key=lambda item: item["source_index"])
                if len({item["source_index"] for item in values}) != len(values):
                    record["ambiguous_reference_order"] = True
        counts["candidate_records"] = len(records)
        counts["reference_occurrences"] = occurrences
        counts["structured_tables_present"] = sum(("__SGen_" + spec[0]).lower() in schema for spec in _SPECS)
        mapped = {("__SGen_" + item[0]).lower() for item in _SPECS}
        mapped.update(("__SGen_" + item[0]).lower() for item in _LINKS + _INTERFACES)
        mapped.update(("__SGen_" + item[0]).lower() for item in _VALUE_LINKS)
        mapped.update(("__SGen_" + item[0]).lower() for item in _GATEWAY_SETTINGS)
        mapped.update(("__SGen_implied_rule_struct", "__SGen_implied_rule_struct_src",
                       "__SGen_implied_rule_struct_src6", "__SGen_implied_rule_struct_dst",
                       "__SGen_implied_rule_struct_dst6", "__SGen_implied_rule_struct_service"))
        mapped = {name.lower() for name in mapped}
        unmapped = []
        for key, name in sorted(schema.items()):
            if not key.startswith("__sgen_") or key in mapped:
                continue
            count = db.execute(f'SELECT count(*) FROM "{name}"').fetchone()[0]
            if count:
                unmapped.append({"source_table": name, "rows": count})
        counts["unmapped_populated_tables"] = len(unmapped)
        counts["missing_columns"] = len(missing_columns)
        if len(records) >= budget:
            raise NativeSQLiteError("candidate-limit")
        records.append({
            "type": "backup-native-sqlite-coverage", "name": "Native SQLite structured coverage",
            "source_fields": {"unmapped_tables": unmapped[:100], "omitted_table_names": max(0, len(unmapped) - 100),
                              "missing_columns": [{"table": table, "column": col}
                                                  for table, col in sorted(missing_columns)]},
            "counts": dict(counts), "semantics": "schema-and-counts-only",
        })
        return records, dict(counts)
    except (sqlite3.Error, OverflowError, UnicodeError) as exc:
        raise NativeSQLiteError("unreadable-sqlite") from exc
    finally:
        db.close()
