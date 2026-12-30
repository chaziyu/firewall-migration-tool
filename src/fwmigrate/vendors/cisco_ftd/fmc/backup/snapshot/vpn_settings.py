"""Typed projections of explicitly linked VMS VPN settings."""
import re

from ....model import (
    CiscoFTDIKEPolicy, CiscoFTDReference, CiscoFTDRAVPNIPsecSettings, CiscoFTDS2SIKESettings,
    CiscoFTDS2SIPsecSettings,
)


def _integer(value):
    return int(value) if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 12 else None


def _flag(value):
    return {"true": True, "false": False}.get(value.lower()) if isinstance(value, str) else None


def _refs(bindings, field):
    return [CiscoFTDReference(source_id=row["id"], name=row.get("name"), source_type="vms-" + row["kind"])
            for row in bindings.get(field, ())]


def project_ike_policy(fields):
    """Project explicit IKEv2 object fields without decoding numeric enums."""
    raw = fields["raw_extra"]

    def tokens(key):
        values = raw.get(key)
        values = values if isinstance(values, list) else [values]
        return [value for value in values if isinstance(value, str)
                and re.fullmatch(r"(?:aes|des|3des|sha|prf|md5|null|gcm)[A-Za-z0-9_-]{0,48}", value, re.I)] or None

    groups = raw.get("dh-grp-list")
    groups = groups if isinstance(groups, list) else [groups]
    return CiscoFTDIKEPolicy(
        **fields, ike_version="IKEv2", priority=_integer(raw.get("priority")),
        lifetime_in_seconds=_integer(raw.get("lifetime")),
        encryption_algorithms=tokens("encryption-list"), integrity_algorithms=tokens("integrity-list"),
        prf_integrity_algorithms=tokens("prf-list"),
        diffie_hellman_groups=[number for value in groups if (number := _integer(value)) is not None] or None)


def project_vpn_setting(config, kind, fields, *, parent, s2s, ra):
    """Return true only for a settings record with a unique archived parent."""
    if not parent or not (s2s or ra):
        return False
    raw = fields["raw_extra"]
    bindings = raw.get("bindings", {})
    attrs = {**fields["source_attributes"], "parent_topology_id": parent["source_id"],
             "parent_topology_name": parent["name"]}
    projected = {**fields, "source_attributes": attrs}
    if kind == "IkeProposal" and s2s:
        config.s2s_ike_settings.append(CiscoFTDS2SIKESettings(
            **projected, ikev2_policies=_refs(bindings, "ike2-bbs") or None))
    elif kind == "IPSecProposalBase" and s2s:
        config.s2s_ipsec_settings.append(CiscoFTDS2SIPsecSettings(
            **projected, ipsec_proposals=_refs(bindings, "transform-sets2") or None,
            lifetime_seconds=_integer(raw.get("life-time-seconds")),
            lifetime_kilobytes=_integer(raw.get("life-time-kilobytes")),
            pfs_enabled=_flag(raw.get("pfs")),
            enable_rri=_flag(raw.get("rri"))))
    elif kind == "IPSecSettings" and ra:
        config.ra_vpn_ipsec_settings.append(CiscoFTDRAVPNIPsecSettings(
            **projected, ikev2_settings={key: value for key, parser in (
                ("use-iKE", _flag), ("ike-keepalive-interval", _integer), ("ike-keepalive-retry", _integer))
                if (value := parser(raw.get(key))) is not None} or None,
            ipsec_settings={key: value for key, parser in (
                ("ipsec-lifetime-in-sec", _integer), ("ipsec-lifetime-in-kB", _integer),
                ("enable-split-tunneling", _flag), ("enable-default-route", _flag))
                if (value := parser(raw.get(key))) is not None} or None,
            nat_keepalive={"native_value": raw["nat-keepalive"]} if "nat-keepalive" in raw else None))
    else:
        return False
    return True
