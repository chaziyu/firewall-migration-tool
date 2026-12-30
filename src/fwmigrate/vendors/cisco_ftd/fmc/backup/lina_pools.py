"""Project explicit local address pool definitions from selected LINA evidence."""

from collections import Counter
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network, IPv6Interface
import re

from ...model import CiscoFTDAddressPool
from .provenance import lina_source_provenance

_NAME = re.compile(r"[A-Za-z0-9_.:/@+-]{1,128}")


def add_lina_pools(config, text, member):
    """Keep pool names local to this selected member and preserve source order."""
    counts = Counter()
    member_key = sha256(member.encode("utf-8")).hexdigest()[:16]
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw or raw[0].isspace():
            continue
        words = raw.split()
        if words[:3] not in (["ip", "local", "pool"], ["ipv6", "local", "pool"]):
            continue
        counts["candidates"] += 1
        if len(words) < 5 or not _NAME.fullmatch(words[3]):
            counts["unsupported"] += 1
            continue
        values = {}
        try:
            if words[0] == "ip" and (len(words) == 5 or len(words) == 7 and words[5] == "mask"):
                start, end = (IPv4Address(value) for value in words[4].split("-", 1))
                if start > end:
                    raise ValueError
                representation = {}
                if len(words) == 7:
                    mask = IPv4Address(words[6])
                    network = IPv4Network(f"0.0.0.0/{mask}")
                    if network.netmask != mask or network.prefixlen >= 31:
                        raise ValueError
                    representation["mask"] = str(mask)
                values = dict(address_family="IPv4", start_address=str(start), end_address=str(end),
                              source_representation=representation or None)
            elif (words[0] == "ipv6" and len(words) == 6 and "/" in words[4]
                  and re.fullmatch(r"[0-9]{1,10}", words[5])):
                start = IPv6Interface(words[4])
                count = int(words[5])
                if count < 1 or int(start.ip) + count - 1 > int(start.network.broadcast_address):
                    raise ValueError
                values = dict(address_family="IPv6", start_address=str(start.ip),
                              source_representation={"prefix_length": start.network.prefixlen, "address_count": count})
        except (ValueError, TypeError):
            pass
        if not values:
            counts["unsupported"] += 1
            continue
        config.address_pools.append(CiscoFTDAddressPool(
            name=words[3], source_id=f"ftd-cli:{member_key}:pool:{number}",
            source_plane="fmc-backup-lina", source_context=member,
            source_attributes={
                "backup_member": member, "source_line_number": number,
                "backup_source_verified": False, "origin": "lina_cli.local-pool",
                **lina_source_provenance(
                    config,
                    member=member,
                    source_path="lina/address-pools",
                    resource_kind="local-address-pool",
                    line_start=number,
                ),
            },
            **values,
        ))
        counts["projected"] += 1
    return dict(counts)
