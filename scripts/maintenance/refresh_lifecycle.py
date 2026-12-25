"""Check public lifecycle evidence and prepare review-only catalog changes.

No credentials, customer data or runtime caches are used. Missing evidence never
deletes catalog entries. --write changes only the checked-out JSON catalogs.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
import os
from pathlib import Path
from typing import Any
import re
import tempfile
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen
from xml.etree import ElementTree as ET

from lxml import html
from fwmigrate.analysis.maintenance import lifecycle as lc

FG_ENDOFLIFE = "https://endoflife.date/api/v1/products/fortios/"
PA_ENDOFLIFE = "https://endoflife.date/api/v1/products/pan-os/"
FG_FIRMWARE = "https://support.fortinet.com/rss/firmware.xml"
FG_SOFTWARE = "https://support.fortinet.com/rss/Software.xml"
FG_HARDWARE = "https://support.fortinet.com/rss/Hardware.xml"
PA_SOFTWARE = "https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-life-summary"
PA_HARDWARE = "https://www.paloaltonetworks.com/services/support/end-of-life-announcements/hardware-end-of-life-dates"
PA_COMPAT = "https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-os-releases-by-model/palo-alto-networks-next-gen-firewalls"
FG_COMPAT = "https://docs.fortinet.com/document/fortigate/latest/fortios-release-notes/760203/introduction-and-supported-models"
ASA_INDEX = "https://www.cisco.com/c/en/us/support/security/adaptive-security-appliance-asa-software/series.html"
ASA_COMPAT = "https://www.cisco.com/c/en/us/td/docs/security/asa/compatibility/asamatrx.html"
ASA_EOL = "https://www.cisco.com/c/en/us/products/collateral/security/asa-firepower-services/asa-release-9-23-asav-asdm-release-7-23-eol.html"
ASA_EOL_914 = "https://www.cisco.com/c/en/us/products/collateral/security/asa-firepower-services/adaptive-security-appliance-eol.html"
ASA_HARDWARE_SOURCES = {
    "ASA 5508-X / 5516-X": "https://www.cisco.com/site/us/en/products/collateral/firewalls/asa-5500-series-next-generation-firewalls/eos-eol-notice-c51-744798.html",
    "Firepower 2100 series": "https://www.cisco.com/c/en/us/products/collateral/security/firepower-ngfw/firepower-2100-series-sec-app-5-yr-sub-eol.html",
}


def fetch(url):
    with urlopen(Request(url, headers={"User-Agent": "FirewallMigrationTool lifecycle review"}), timeout=20) as response:
        raw = response.read(12_000_001)
    if not raw or len(raw) > 12_000_000:
        raise ValueError("empty or oversized source")
    return raw


def valid_source_data(name: str, data: Any) -> bool:
    if not isinstance(data, dict) or not data:
        return False
    if name == "rss":
        return all(lc._BRANCH_RE.fullmatch(str(k)) and isinstance(v, str) and lc._VERSION_RE.fullmatch(v) and v.rsplit(".", 1)[0] == k for k, v in data.items())
    for branch, fields in data.items():
        if not lc._BRANCH_RE.fullmatch(str(branch)) or not isinstance(fields, dict):
            return False
        for field in ("release_date", "eoes", "eos"):
            value = fields.get(field)
            if value is not None and lc._valid_iso_date(value) != value:
                return False
        version_parser = lc._parse_panos_version_tuple if name == "panos" else lc._parse_version_tuple
        if fields.get("latest") is not None:
            parsed = version_parser(fields["latest"])
            if parsed is None or ".".join(map(str, parsed[:2])) != branch:
                return False
        if name == "panos" and fields.get("latest_date") is not None:
            if lc._valid_iso_date(fields["latest_date"]) != fields["latest_date"]:
                return False
    return True


def endoflife_branches(raw, *, panos=False):
    payload = json.loads(raw)
    result = payload.get("result") if isinstance(payload, dict) else None
    releases = result.get("releases") if isinstance(result, dict) else None
    if not isinstance(releases, list) or not releases:
        raise ValueError("missing lifecycle releases")
    out = {}
    for release in releases:
        if not isinstance(release, dict):
            continue
        branch = str(release.get("name") or "").strip()
        if not lc._BRANCH_RE.fullmatch(branch):
            continue
        latest = release.get("latest")
        version = (latest.get("name") if isinstance(latest, dict) else latest)
        fields = {
            "release_date": lc._valid_iso_date(release.get("releaseDate")),
            "eos": lc._valid_iso_date(release.get("eolFrom")),
            "latest": version.strip() or None if isinstance(version, str) else None,
        }
        if panos:
            fields["latest_date"] = lc._valid_iso_date(latest.get("date")) if isinstance(latest, dict) else None
        else:
            fields["eoes"] = lc._valid_iso_date(release.get("eoasFrom"))
        out[branch] = fields
    if not valid_source_data("panos" if panos else "endoflife", out):
        raise ValueError("invalid lifecycle releases")
    return out


def fortios_latest(raw):
    root = ET.fromstring(raw)
    if root.tag != "rss" or root.find("channel") is None:
        raise ValueError("invalid firmware RSS")
    latest = {}
    for item in root.findall("./channel/item"):
        match = re.fullmatch(r"FortiOS\s+(\d+\.\d+\.\d+)", (item.findtext("title") or "").strip())
        if not match:
            continue
        version = match[1]
        branch = version.rsplit(".", 1)[0]
        if branch not in latest or lc._parse_version_tuple(version) > lc._parse_version_tuple(latest[branch]):
            latest[branch] = version
    if not valid_source_data("rss", latest):
        raise ValueError("no valid GA FortiOS releases")
    return latest


def clean(value):
    return " ".join(value.replace("\xa0", " ").split())


def date_value(value):
    value = re.sub(r"(?<=\d)(?:st|nd|rd|th)\b", "", clean(value)).rstrip("^*+ ")
    for fmt in ("%Y-%m-%d", "%B %d, %Y", "%b %d, %Y", "%m/%d/%Y"):
        try:
            return datetime.strptime(value, fmt).date().isoformat()
        except ValueError:
            pass
    return None


def rows(raw):
    document = html.fromstring(raw)
    return [[ [clean(" ".join(cell.itertext())) for cell in row.xpath("./th|./td|./div/th|./div/td")]
              for row in table.xpath(".//tr")] for table in document.xpath("//table")]


def unique_records(records):
    """Reject conflicting duplicate identities, rather than choosing first/last."""
    out, conflicts = {}, set()
    for key, values in records:
        if key in out and out[key] != values:
            conflicts.add(key)
        out[key] = values
    for key in conflicts:
        del out[key]
    if not out:
        raise ValueError("no unambiguous records")
    return out


def rss_records(raw, hardware=False):
    root = ET.fromstring(raw)
    if root.tag != "rss" or root.find("channel") is None:
        raise ValueError("not an RSS feed")
    fields = ({"End of Order": "eoo", "Last Service Extension": "lsed", "End of Support": "eos",
               "Last Supported Software Version": "last_supported_firmware"} if hardware else
              {"Release": "release_date", "End of Engineering Support": "eoes", "End of Support": "eos"})
    records = []
    for item in root.findall("./channel/item"):
        title = (item.findtext("title") or "").strip()
        description = item.findtext("description") or ""
        parts = dict((key.strip(), value.strip().rstrip(",")) for key, value in
                     re.findall(r"([^:<>,]+):\s*([^<]+)", description))
        if hardware:
            match = re.fullmatch(r"(FortiGate|FortiWiFi|FortiGate Rugged)-([0-9][A-Z0-9-]+)", title, re.I)
            if not match or parts.get("Category") not in ("FortiGate", "FortiWiFi", "FortiGate Rugged"):
                continue
            prefix = {"fortigate": "FG", "fortiwifi": "FWF", "fortigate rugged": "FGR"}[match[1].lower()]
            key = prefix + "-" + match[2].upper()
        else:
            match = re.fullmatch(r"FortiOS (\d+\.\d+)", title)
            if not match:
                continue
            key = match[1]
        values = {}
        for label, field in fields.items():
            value = parts.get(label, "")
            if field == "last_supported_firmware":
                if re.fullmatch(r"\d+\.\d+(?:\.(?:\d+|x))?", value):
                    values[field] = value
            elif parsed := date_value(value):
                values[field] = parsed
        if values:
            records.append((key, values))
    return unique_records(records)


def firmware_dates(raw):
    """RSS publication dates for exact firmware release titles."""
    records = []
    for item in ET.fromstring(raw).findall("./channel/item"):
        match = re.fullmatch(r"FortiOS (\d+\.\d+\.\d+)", item.findtext("title") or "")
        if not match:
            continue
        try:
            published = parsedate_to_datetime(item.findtext("pubDate")).date().isoformat()
        except (TypeError, ValueError, OverflowError):
            continue
        records.append((match[1], published))
    return unique_records(records)


def panos_software(raw):
    records = []
    for table in rows(raw):
        if not any("PAN-OS & Panorama" in cell for row in table for cell in row):
            continue
        for row in table:
            if len(row) < 3 or not re.fullmatch(r"\d+\.\d+", row[0]):
                continue
            values = {"release_date": date_value(row[1]), "standard_support_end": date_value(row[2])}
            if len(row) >= 5:
                values["extended_support_end"] = date_value(row[4])
            if values["release_date"] and values["standard_support_end"]:
                values["eos"] = values["standard_support_end"]
                records.append((row[0], {k: v for k, v in values.items() if v}))
    return unique_records(records)


def panos_hardware(raw):
    records = []
    for table in rows(raw):
        if not any("End-of-Sale Product" in row for row in table):
            continue
        for row in table:
            if len(row) < 5:
                continue
            # Exact appliance SKUs only, not series, components or suffix variants.
            names = [token.removeprefix("PAN-") for token in row[0].split()
                     if re.fullmatch(r"PAN-PA-\d+[A-Z]?", token)]
            if not names:
                continue
            eoo, eos = date_value(row[1]), date_value(row[2])
            if not (eoo and eos and eoo <= eos):
                continue
            values = {"end_of_sale": eoo, "end_of_life": eos}
            match = re.match(r"PAN-OS (\d+\.\d+)\b", row[4])
            if match:
                values["last_supported_os"] = match[1]
            for name in names:
                records.append((name, values.copy()))
    return unique_records(records)


def fortios_models(raw):
    document = html.fromstring(raw)
    title = clean(document.xpath("string(//title)"))
    match = re.search(r"FortiOS (\d+\.\d+)\.\d+", title)
    if not match:
        raise ValueError("missing release-specific supported-model title")
    models = set()
    for table in rows(raw):
        for row in table:
            if len(row) == 2 and row[0] in ("FortiGate", "FortiWiFi", "FortiGate Rugged", "FortiFirewall"):
                models.update(re.findall(r"\b(?:FG|FWF|FGR|FFW)-[A-Z0-9]+(?:-[A-Z0-9]+)*\b", row[1]))
    if len(models) < 20:
        raise ValueError("incomplete supported-model table")
    # Chassis member tables are distinct from the main product-family table.
    for table in rows(raw):
        for row in table:
            if len(row) == 2 and re.fullmatch(r"FG-\d+[A-Z]", row[0]):
                models.update(re.findall(r"\bFG-[A-Z0-9]+(?:-[A-Z0-9]+)*\b", row[1]))
    return {"branch": match[1], "models": sorted(models)}


def panos_compat(raw):
    records = []
    for table in rows(raw):
        if not table or not table[0] or table[0][0] != "Palo Alto Networks Firewall Model":
            continue
        branches = [re.match(r"PAN-OS (\d+\.\d+)", cell) for cell in table[0][1:]]
        for row in table[1:]:
            if len(row) != len(branches) + 1 or not re.fullmatch(r"PA-\d+[A-Z]?(?:-[A-Z0-9]+)*", row[0]):
                continue
            # Only explicit checkmarks establish positive branch compatibility.
            supported = [m[1] for m, value in zip(branches, row[1:]) if m and value in ("√", "✓", "✔")]
            if supported:
                records.append((row[0], supported))
    return unique_records(records)


def asa_releases(raw, branch):
    document = html.fromstring(raw)
    releases = []
    for heading in document.xpath("//h2|//h3|//h4|//h5|//h6"):
        match = re.fullmatch(r"New Features in ASA (" + re.escape(branch) + r"\(\d+(?:\.\d+)?\))", clean(heading.text_content()))
        if not match:
            continue
        version = match[1]
        # Cisco's parenthesized dotted maintenance notation maps to interim.
        version = re.sub(r"\((\d+)\.(\d+)\)", r"(\1)\2", version)
        next_heading = heading.xpath("following::*[self::h2 or self::h3 or self::h4 or self::h5 or self::h6][1]")
        released = clean(next_heading[0].text_content()) if next_heading else ""
        published = date_value(released.removeprefix("Released: ")) if released.startswith("Released: ") else None
        if published and lc._parse_asa_version(version)[1]:
            releases.append((version, published))
    if not releases:
        raise ValueError("no dated ASA release headings")
    version, published = max(releases, key=lambda item: lc._parse_asa_version(item[0])[1])
    return {"latest": version, "latest_date": published}


def asa_links(raw):
    links = {}
    for href in html.fromstring(raw).xpath("//a/@href"):
        url = urljoin(ASA_INDEX, href)
        parsed = urlparse(url)
        match = re.fullmatch(r"/c/en/us/td/docs/security/asa/asa(\d{3})/release/notes/asarn\1\.html", parsed.path)
        if parsed.scheme == "https" and parsed.hostname == "www.cisco.com" and match:
            digits = match[1]
            links[digits[0] + "." + digits[1:]] = "https://www.cisco.com" + parsed.path
    if not links:
        raise ValueError("no ASA release-note links")
    return links


def asa_eol_links(raw):
    found = {}
    for anchor in html.fromstring(raw).xpath("//a[@href]"):
        label = clean(" ".join(anchor.itertext()))
        if not ("End-of-Life Announcement" in label and "Adaptive Security Appliance" in label):
            continue
        match = re.search(r"\(ASA\) Release (\d+\.\d+)\(x\)", label)
        url = urljoin(ASA_INDEX, anchor.get("href"))
        parsed = urlparse(url)
        if match and parsed.scheme == "https" and parsed.hostname == "www.cisco.com" and parsed.path.startswith("/c/en/us/products/collateral/") and parsed.path.endswith(".html"):
            found.setdefault(match[1], set()).add("https://www.cisco.com" + parsed.path)
    return {branch: next(iter(urls)) for branch, urls in found.items() if len(urls) == 1}


def asa_compat(raw):
    evidence = []
    for table in rows(raw):
        if not table:
            continue
        for row in table:
            if len(row) > 1 and re.search(r"\b(?:ASA 55\d\d|Firepower|Secure Firewall|ASAv)\b", row[0], re.I):
                evidence.append(row)
    if not evidence:
        raise ValueError("no explicit ASA platform rows")
    return evidence


def hardware_differences(results):
    """Review positive evidence only; disappearance is not evidence of EOL."""
    fg = json.loads(lc._CATALOG_PATH.read_text(encoding="utf-8"))
    pa = json.loads(lc._PA_CATALOG_PATH.read_text(encoding="utf-8"))
    differences = {}
    for source, catalog in (("fg_hardware", fg), ("pa_hardware", pa)):
        records = []
        for model, values in results.get(source, {}).items():
            existing = catalog.get("models", {}).get(model, {})
            for field, value in values.items():
                if existing.get(field) != value or existing.get("field_verification", {}).get(field) != "verified":
                    records.append({"model": model, "field": field, "current": existing.get(field),
                                    "candidate": value, "verification": existing.get("field_verification", {}).get(field, "unverified")})
        if records:
            differences[source] = records
    compat = results.get("fg_compat")
    if compat:
        previous = fg.get("supported_models", {}).get(compat["branch"], {}).get("models", [])
        additions = sorted(set(compat["models"]) - set(previous))
        missing = sorted(set(previous) - set(compat["models"]))
        if additions or missing:
            differences["fg_compat"] = {"branch": compat["branch"], "new_positive_evidence": additions,
                                        "missing_requires_review": missing}
    pa_compat_changes = []
    for model, branches in results.get("pa_compat", {}).items():
        existing = pa.get("models", {}).get(model, {}).get("supported_branches", {})
        additions = sorted(set(branches) - set(existing))
        if additions:
            pa_compat_changes.append({"model": model, "new_positive_evidence": additions})
    if pa_compat_changes:
        differences["pa_compat"] = pa_compat_changes
    return differences


def asa_eol(raw, hardware=False):
    fields = {}
    for table in rows(raw):
        for row in table:
            if len(row) < 3:
                continue
            label = row[0].lower()
            if hardware and ("app sw" in label or "os sw" in label):
                continue
            if not hardware and re.search(r"\bhw\b", label):
                continue
            if label.startswith("last date of support"):
                field = "eos"
            elif label.startswith("end of sw maintenance") or label.startswith("end of software maintenance"):
                field = "maintenance_end"
            elif label.startswith("end of vulnerability/security support"):
                field = "security_support_end"
            elif label.startswith("end-of-sale date"):
                field = "end_of_sale"
            else:
                continue
            value = date_value(row[-1])
            if value:
                if field in fields and fields[field] != value:
                    raise ValueError("conflicting ASA milestones")
                fields[field] = value
    if "eos" not in fields:
        raise ValueError("no final support date")
    return fields


def merge_dates(entry, fields, source, official, findings):
    for key, value in fields.items():
        if key in ("latest", "latest_date") or not value:
            continue
        provenance = entry.get("field_provenance", {}).get(key, {})
        verified = provenance.get("verification_status") == "verified" or entry.get("field_verification", {}).get(key) == "verified"
        if verified and entry.get(key) != value:
            findings.append(f"Verified field conflict: {source} {key}: {entry.get(key)} -> {value}; retained for review")
            continue
        if entry.get(key) != value or (official and not verified):
            entry[key] = value
            entry.setdefault("field_provenance", {})[key] = {"source": source, "verification_status": "verified" if official else "source_snapshot"}
            if "field_verification" in entry:
                entry["field_verification"][key] = "verified" if official else "source_snapshot"

def patch(entry, values, source, parser, *, official=False, verified=False, findings=None):
    """Non-regressing updates, with release-date pairs and reviewable provenance."""
    version = values.get("latest")
    old = parser(entry.get("latest"))
    new = parser(version)
    if not new:
        return
    if old and new < old:
        if findings is not None:
            findings.append(f"Older release {version} from {source}; retained {entry['latest']}")
        return
    existing_provenance = entry.get("field_provenance", {}).get("latest", {})
    if (verified or existing_provenance.get("verification_status") == "verified") and not official:
        return
    if new == old and not values.get("latest_date"):
        return
    date = values.get("latest_date")
    if new != old:
        entry["latest"] = version
        entry["latest_date"] = date
    elif date:
        entry["latest_date"] = date
    else:
        return
    entry.setdefault("field_provenance", {})["latest"] = {
        "source": source, "verification_status": "verified" if official else "source_snapshot"}
    if date:
        entry["field_provenance"]["latest_date"] = entry["field_provenance"]["latest"].copy()


def update_catalog(path, changes, *, write):
    data = json.loads(path.read_text(encoding="utf-8"))
    original = json.dumps(data, sort_keys=True)
    changes(data)
    if json.dumps(data, sort_keys=True) == original:
        return False
    data["updated_at"] = datetime.now(timezone.utc).date().isoformat()
    if path == lc._PA_CATALOG_PATH and not lc._valid_pa_catalog(data):
        raise ValueError("Invalid PAN-OS candidate")
    print(f"{'Updating' if write else 'Would update'} {path.name}")
    if write:
        fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".lifecycle-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream, indent=2, ensure_ascii=False)
                stream.write("\n")
            os.replace(temp, path)
        finally:
            Path(temp).unlink(missing_ok=True)
    return True


def refresh(write=False, hardware=False, report_path=None):
    results, failures, findings = {}, [], []
    def checked(name, call):
        try:
            result = call()
            if not result:
                raise ValueError("empty source")
            results[name] = result
        except Exception as exc:
            failures.append(name)
            print(f"{name}: {type(exc).__name__}; retaining snapshot")
    jobs = {
        "endoflife": lambda: endoflife_branches(fetch(FG_ENDOFLIFE)),
        "rss": lambda: fortios_latest(fetch(FG_FIRMWARE)),
        "fg_dates": lambda: firmware_dates(fetch(FG_FIRMWARE)),
        "fg_software": lambda: rss_records(fetch(FG_SOFTWARE)),
        "panos": lambda: endoflife_branches(fetch(PA_ENDOFLIFE), panos=True),
        "pa_software": lambda: panos_software(fetch(PA_SOFTWARE)),
        "asa_index": lambda: asa_links(fetch(ASA_INDEX)),
        "asa_eol_links": lambda: asa_eol_links(fetch(ASA_INDEX)),
    }
    if hardware:
        jobs.update({"fg_hardware": lambda: rss_records(fetch(FG_HARDWARE), True),
                     "pa_hardware": lambda: panos_hardware(fetch(PA_HARDWARE)),
                     "fg_compat": lambda: fortios_models(fetch(FG_COMPAT)),
                     "pa_compat": lambda: panos_compat(fetch(PA_COMPAT)),
                     "asa_compat": lambda: asa_compat(fetch(ASA_COMPAT))})
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda pair: checked(*pair), jobs.items()))
    eol_links = {"9.23": ASA_EOL, "9.14": ASA_EOL_914, **results.get("asa_eol_links", {})}
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda pair: checked("asa_eol:" + pair[0], lambda: asa_eol(fetch(pair[1]))), sorted(eol_links.items())))
    if hardware:
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda pair: checked("asa_hardware:" + pair[0],
                                              lambda: {"source": pair[1], **asa_eol(fetch(pair[1]), hardware=True)}),
                          ASA_HARDWARE_SOURCES.items()))
    links = results.get("asa_index", {})
    # Known official pages remain usable even if the discovery index is unavailable.
    for branch in ("9.22", "9.23", "9.24", "9.20", "9.18"):
        digits = branch.replace(".", "")
        links.setdefault(branch, f"https://www.cisco.com/c/en/us/td/docs/security/asa/asa{digits}/release/notes/asarn{digits}.html")
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda pair: checked("asa:" + pair[0], lambda: asa_releases(fetch(pair[1]), pair[0])), sorted(links.items())))

    def fortigate(data):
        for branch, fields in results.get("fg_software", {}).items():
            merge_dates(data["branches"].setdefault(branch, {}), fields, FG_SOFTWARE, True, findings)
        for branch, fields in results.get("endoflife", {}).items():
            if not any(fields.values()):
                continue
            entry = data["branches"].setdefault(branch, {})
            merge_dates(entry, fields, FG_ENDOFLIFE, False, findings)
            patch(entry, {"latest": fields.get("latest")}, FG_ENDOFLIFE, lc._parse_version_tuple,
                  verified=entry.get("field_provenance", {}).get("latest", {}).get("verification_status") == "verified", findings=findings)
        for branch, version in results.get("rss", {}).items():
            patch(data["branches"].setdefault(branch, {}), {"latest": version, "latest_date": results.get("fg_dates", {}).get(version)},
                  FG_FIRMWARE, lc._parse_version_tuple, official=True, findings=findings)
        # Hardware evidence is review-only: exact SKU aliases and support exceptions need confirmation.

    def panos(data):
        for branch, fields in results.get("pa_software", {}).items():
            entry = data["branches"].setdefault(branch, {"field_verification": {}})
            merge_dates(entry, fields, PA_SOFTWARE, True, findings)
        for branch, fields in results.get("panos", {}).items():
            entry = data["branches"].setdefault(branch, {"field_verification": {}})
            verification = entry["field_verification"]
            # Secondary dates are evidence, not verified PAN-OS support milestones.
            if verification.get("standard_support_end") != "verified":
                merge_dates(entry, {key: fields.get(key) for key in ("release_date", "eos")}, PA_ENDOFLIFE, False, findings)
            before = (entry.get("latest"), entry.get("latest_date"))
            patch(entry, fields, PA_ENDOFLIFE, lc._parse_panos_version_tuple,
                  verified=verification.get("latest") == "verified", findings=findings)
            if before != (entry.get("latest"), entry.get("latest_date")):
                verification["latest"] = verification["latest_date"] = "source_snapshot"
                entry["firmware_source"] = {"feed": PA_ENDOFLIFE}

    def asa(data):
        for branch, url in links.items():
            if fields := results.get("asa:" + branch):
                patch(data["branches"].setdefault(branch, {}), fields, url,
                      lambda version: lc._parse_asa_version(version)[1], official=True, findings=findings)
        for branch, url in eol_links.items():
            if fields := results.get("asa_eol:" + branch):
                merge_dates(data["branches"].setdefault(branch, {}), fields, url, True, findings)

    changed = [path.name for path, apply in ((lc._CATALOG_PATH, fortigate), (lc._PA_CATALOG_PATH, panos), (lc._ASA_CATALOG_PATH, asa))
               if update_catalog(path, apply, write=write)]
    report = {"changed_catalogs": changed, "failed_sources": sorted(failures), "review_findings": sorted(set(findings)),
              "hardware_differences": hardware_differences(results) if hardware else {},
              "hardware_review": {name: results[name] for name in ("fg_hardware", "pa_hardware", "fg_compat", "pa_compat", "asa_compat") if name in results}}
    report["hardware_review"].update({name: value for name, value in results.items() if name.startswith("asa_hardware:")})
    if report_path:
        Path(report_path).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key not in ("hardware_review", "hardware_differences")}, indent=2))
    return 0 if any(name in results for name in ("endoflife", "rss", "panos", "fg_software", "pa_software")) or any(name.startswith("asa:") for name in results) else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--hardware", action="store_true", help="Check hardware and compatibility evidence for review")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    raise SystemExit(refresh(args.write, args.hardware, args.report))
