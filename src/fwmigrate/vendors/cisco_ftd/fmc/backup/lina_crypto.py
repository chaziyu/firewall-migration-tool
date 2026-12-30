"""Project explicit archived IKEv2 and IPsec proposal clauses without secrets."""
from collections import defaultdict
import re

from ...model import CiscoFTDIKEPolicy, CiscoFTDIPsecProposal
from .provenance import lina_source_provenance

_IKE = re.compile(r"crypto ikev2 policy ([0-9]{1,5})", re.I)
_PROPOSAL = re.compile(r"crypto ipsec ikev2 ipsec-proposal ([A-Za-z0-9_.-]{1,128})", re.I)
_ENCRYPTION = re.compile(r"(?:aes(?:-(?:192|256))?|aes-gcm(?:-(?:192|256))?|3des|des|null)", re.I)
_HASH = re.compile(r"(?:sha(?:-?(?:1|256|384|512))?|md5|none|null)", re.I)
_MAX_RECORDS = 4096
_MAX_CLAUSES = 128


def _clause(line, kind):
    parts = line.split()
    if kind == "ike" and len(parts) >= 2:
        key, values = parts[0].casefold(), parts[1:]
        if key == "lifetime" and len(values) == 2 and values[0].casefold() == "seconds" and re.fullmatch(r"[0-9]{1,10}", values[1]):
            return "lifetime_in_seconds", int(values[1])
        if key == "group" and all(re.fullmatch(r"[0-9]{1,4}", value) for value in values):
            return "diffie_hellman_groups", [int(value) for value in values]
        pattern = _ENCRYPTION if key == "encryption" else _HASH if key in {"integrity", "prf"} else None
        target = {"encryption": "encryption_algorithms", "integrity": "integrity_algorithms",
                  "prf": "prf_integrity_algorithms"}.get(key)
    elif kind == "proposal" and len(parts) >= 4 and [part.casefold() for part in parts[:2]] == ["protocol", "esp"]:
        key, values = parts[2].casefold(), parts[3:]
        pattern = _ENCRYPTION if key == "encryption" else _HASH if key == "integrity" else None
        target = {"encryption": "encryption_algorithms", "integrity": "integrity_algorithms"}.get(key)
    else:
        return None
    if pattern and target and len(values) <= 32 and all(pattern.fullmatch(value) for value in values):
        return target, values
    return None


def add_lina_crypto(config, text, member):
    """Keep explicit clauses and line provenance; never read key or certificate blocks."""
    records, current, omitted, truncated = [], None, 0, False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not raw[:1].isspace() or line.startswith("!"):
            current = None
            if not line or line.startswith("!"):
                continue
            ike, proposal = _IKE.fullmatch(line), _PROPOSAL.fullmatch(line)
            if ike or proposal:
                if len(records) >= _MAX_RECORDS:
                    truncated = True
                    continue
                current = {"kind": "ike" if ike else "proposal", "identity": (ike or proposal)[1],
                           "line": number, "clauses": [], "unrecognized_count": 0}
                records.append(current)
            continue
        if not current or not line:
            continue
        parsed = _clause(line, current["kind"]) if len(line) <= 1024 else None
        if not parsed:
            current["unrecognized_count"] += 1
            omitted += 1
        elif len(current["clauses"]) >= _MAX_CLAUSES:
            truncated = True
            current["unrecognized_count"] += 1
        else:
            field, value = parsed
            current["clauses"].append({"field": field, "value": value, "line": number})
    for record in records:
        values = defaultdict(list)
        for clause in record["clauses"]:
            values[clause["field"]].append(clause["value"])
        conflicts = [key for key, items in values.items() if any(value != items[0] for value in items[1:])]
        projected = {key: items[0] for key, items in values.items() if key not in conflicts}
        identity, line = record["identity"], record["line"]
        line_end = max([line, *(clause["line"] for clause in record["clauses"])])
        attrs = {"source_plane": "fmc-backup-lina", "backup_member": member, "source_line_number": line,
                 "backup_source_verified": False, "native_kind": record["kind"],
                 **lina_source_provenance(
                     config,
                     member=member,
                     source_path="lina/crypto",
                     resource_kind=f"{record['kind']}-policy",
                     line_start=line,
                     line_end=line_end,
                 )}
        common = {"source_plane": "fmc-backup-lina", "source_context": member, "source_attributes": attrs,
                  "raw_extra": {"clauses": record["clauses"], "conflicting_fields": conflicts,
                                "unrecognized_clause_count": record["unrecognized_count"]}}
        if record["kind"] == "ike":
            config.ike_policies.append(CiscoFTDIKEPolicy(
                **common, name=f"IKEv2 policy {identity}", source_id=f"lina:ikev2-policy:{identity}:{line}",
                ike_version="IKEv2", priority=int(identity), **projected))
        else:
            config.ipsec_proposals.append(CiscoFTDIPsecProposal(
                **common, name=identity, source_id=f"lina:ipsec-proposal:{identity}:{line}",
                ike_version="IKEv2", **projected))
    config.source_metadata["lina_crypto_accounting"] = {
        "records": len(records), "unrecognized_clauses": omitted, "limit_reached": truncated,
        "scope": "ARCHIVED_CLI_UNVERIFIED",
    }
    if records:
        config.source_metadata.setdefault("coverage", {})["vpn"] = {
            "status": "PARTIAL", "reason": "Archived CLI crypto definitions; effective policy and live state unverified"
        }
    return len(records)
