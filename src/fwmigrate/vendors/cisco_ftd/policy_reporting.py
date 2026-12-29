"""Typed FMC policy logging observations with scoped destination candidates."""
from collections import defaultdict


def access_logging_rows(config):
    if config.source_plane != "fmc-backup":
        return
    destinations = defaultdict(list)
    for item in config.management_settings:
        attrs = item.source_attributes
        domain = attrs.get("domain_id")
        context = attrs.get("source_context")
        if (item.setting == "AlertConfig" and domain and context and attrs.get("source_id")
                and str(item.typed_values.get("type", "")).casefold() == "syslog"):
            destinations[(context, domain, attrs["source_id"])].append(item)
    for item in config.access_control_logging_settings:
        fields = item.raw_extra
        result = {"policy": item.policy_name, "policy_id": item.policy_id,
                  "severity": fields.get("severity"), "use_platform_syslog": fields.get("usePlatformSettingSyslog"),
                  "source_plane": item.source_plane, "scope": item.source_context}
        for field in ("syslogServer", "fileMalware.syslogServer", "ipsPolicy.syslogServer"):
            uid = fields.get(field)
            if uid is None:
                continue
            matches = destinations.get((item.source_context, item.domain_id, uid), ()) if item.domain_id else ()
            result[field] = uid
            if len(matches) == 1:
                match = matches[0]
                result[field + "_status"] = "Scoped candidate"
                result[field + "_host"] = match.typed_values.get("syslog.host")
                if match.typed_values.get("syslog.port") is not None:
                    result[field + "_port"] = match.typed_values.get("syslog.port")
                if match.name:
                    result[field + "_name"] = match.name
            elif len(matches) > 1:
                result[field + "_status"] = "Ambiguous"
            else:
                result[field + "_status"] = "Unverified"
        result["file_logging"] = {k.removeprefix("fileMalware."): v for k, v in fields.items()
                                  if k.startswith("fileMalware.")}
        result["ips_logging"] = {k.removeprefix("ipsPolicy."): v for k, v in fields.items()
                                 if k.startswith("ipsPolicy.")}
        yield result
