"""Project explicit archived LINA remote-access tunnel groups without resolving names."""
from collections import defaultdict
from hashlib import sha256

from ...model import CiscoFTDReference, CiscoFTDRAVPNConnectionProfile
from .provenance import lina_source_provenance


def add_lina_connection_profiles(config, records, member):
    """Keep ambiguous type declarations as evidence only. Never infer a tunnel type."""
    types = defaultdict(list)
    settings = defaultdict(list)
    for row in records:
        if row["kind"] == "tunnel-group-type":
            types[row["name"]].append(row)
        elif row["kind"] in {"tunnel-group-clause", "tunnel-group-setting"}:
            settings[row["name"]].append(row)

    member_key = sha256(member.encode("utf-8")).hexdigest()[:16]
    for name, declarations in types.items():
        if {row["type"] for row in declarations} != {"remote-access"}:
            continue
        general = [row for row in settings[name] if row.get("section") == "general-attributes"]
        web = [row for row in settings[name] if row.get("section") == "webvpn-attributes"]

        def values(field, rows):
            return [row.get("value") or " ".join(row.get("values", ()))
                    for row in rows if row["field"] == field]

        def single_ref(field, source_type):
            found = values(field, general)
            if len(set(found)) != 1:
                return None
            return CiscoFTDReference(name=found[0], source_type=source_type)

        pools = values("address-pool", general)
        auth = values("authentication-server-group", general)
        # A fallback method is part of the native command, not the server name.
        auth_names = [value.split()[0] for value in auth if value.split()]
        auth_ref = (CiscoFTDReference(name=auth_names[0], source_type="AAAGroup")
                    if len(set(auth_names)) == 1 and auth_names[0].casefold() not in {"local", "none"} else None)
        line = declarations[0]["source_line_number"]
        config.ra_vpn_connection_profiles.append(CiscoFTDRAVPNConnectionProfile(
            name=name, source_id=f"ftd-cli:{member_key}:tunnel-group:{line}",
            source_plane="fmc-backup-lina", source_context=member,
            default_group_policy=single_ref("default-group-policy", "GroupPolicy"),
            authentication_server=auth_ref,
            address_pools=[CiscoFTDReference(name=value, source_type="AddressPool") for value in pools] or None,
            connection_settings={"authentication_server_group": auth or None,
                                 "group_alias": values("group-alias", web) or None},
            source_attributes={"source_plane": "ftd_archived_cli", "origin": "lina_cli.tunnel-group",
                               "backup_member": member, "source_line_number": line,
                               "backup_source_verified": False,
                               **lina_source_provenance(
                                   config,
                                   member=member,
                                   source_path="lina/vpn/tunnel-groups",
                                   resource_kind="remote-access-connection-profile",
                                   line_start=line,
                               )},
        ))
