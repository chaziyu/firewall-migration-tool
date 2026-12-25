"""Reported external CA metadata, independent of VPN certificate membership."""
from datetime import datetime, timezone


def external_ca_rows(config):
    for item in config.native_resources:
        if item.source_attributes.get("resource_type") != "PKI_ExternalCA":
            continue
        yield {
            "name": item.name,
            "source_id": item.source_id,
            "source_plane": item.source_plane,
            "valid_start_date": item.raw_extra.get("valid_start_date"),
            "valid_end_date": item.raw_extra.get("valid_end_date"),
            "signature_algorithm": item.raw_extra.get("signature_algorithm"),
            "is_cert_authority": item.raw_extra.get("is_cert_authority"),
        }


def reported_certificate_date(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        # Native PKI_ExternalCA records use an English month name and GMT/UTC.
        parts = value.split()
        months = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
        if len(parts) != 5 or parts[0] not in months or parts[-1] not in {"GMT", "UTC"}:
            return None
        try:
            hour, minute, second = map(int, parts[2].split(":"))
            date = datetime(int(parts[3]), months.index(parts[0]) + 1, int(parts[1]),
                            hour, minute, second)
        except ValueError:
            return None
    return date.replace(tzinfo=timezone.utc) if date.tzinfo is None else date.astimezone(timezone.utc)
