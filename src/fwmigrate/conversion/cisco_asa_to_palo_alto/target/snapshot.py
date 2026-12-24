"""PAN-OS 11.1 Target Configuration Snapshot Ingestion (strictly without referencing PANOSConfig)."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_network
from typing import Any


@dataclass(frozen=True, slots=True)
class PANTargetObject:
    section: str
    vsys: str
    name: str | None
    values: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PANTargetSnapshot:
    version: str | None
    is_panorama: bool
    available_vsys: frozenset[str]
    validation_errors: bool
    objects: tuple[PANTargetObject, ...]
    present_sections: frozenset[tuple[str, str]]
    digest: str | None = None

    def objects_in(self, section: str, vsys: str) -> tuple[PANTargetObject, ...]:
        return tuple(
            obj for obj in self.objects if obj.section == section and obj.vsys == vsys and obj.name is not None
        )

    def section_is_known(self, section: str, vsys: str) -> bool:
        return (section, vsys) in self.present_sections or (section, "shared") in self.present_sections


def canonical_pan_fingerprint(section: str, fields: dict[str, Any]) -> tuple[Any, ...]:
    norm: list[tuple[str, Any]] = []
    for k in sorted(fields):
        if k in {"description", "tag", "name", "uuid"}:
            continue
        v = fields[k]
        if k == "ip-netmask" and isinstance(v, str):
            try:
                v = str(ip_network(v, strict=False))
            except ValueError:
                pass
        elif isinstance(v, (list, tuple, set)):
            v = tuple(sorted(str(x) for x in v)) if k in {"static-members", "members", "interfaces"} else tuple(str(x) for x in v)
        norm.append((k, v))
    return (section, tuple(norm))


def build_pan_target_snapshot(target: Any | None, *, target_digest: str | None = None) -> PANTargetSnapshot | None:
    if target is None:
        return None
    if isinstance(target, PANTargetSnapshot):
        return target

    if isinstance(target, dict):
        objs = []
        present: set[tuple[str, str]] = set()
        for sec in target.get("present_sections", ()) or ():
            if isinstance(sec, (list, tuple)) and len(sec) == 2:
                present.add((str(sec[0]), str(sec[1])))
        for entry in target.get("objects", ()) or ():
            sec = str(entry["section"])
            vsys = str(entry.get("vsys", "vsys1"))
            present.add((sec, vsys))
            objs.append(PANTargetObject(sec, vsys, entry.get("name"), dict(entry.get("values") or {})))
        return PANTargetSnapshot(
            version=str(target.get("version") or "11.1"),
            is_panorama=bool(target.get("is_panorama", False)),
            available_vsys=frozenset(target.get("available_vsys", ("vsys1",))),
            validation_errors=bool(target.get("validation_errors", False)),
            objects=tuple(objs),
            present_sections=frozenset(present),
            digest=target_digest or target.get("digest"),
        )

    # Structural read over PaloAltoSourceResult without importing vendor config class names
    cfg = getattr(target, "config", None)
    if cfg is None:
        raise ValueError("Unsupported PAN-OS target snapshot type")
    version = getattr(cfg, "source_version", None) or getattr(cfg, "detail_version", None)
    records = tuple(getattr(cfg, "source_objects", ()) or ())
    vsys_set: set[str] = set()
    is_pano = False
    objs = []
    present = set()
    for rec in records:
        scope = getattr(rec, "scope", None)
        kind = getattr(scope, "kind", "vsys") if scope else "vsys"
        if kind in {"device-group", "template", "template-stack"}:
            is_pano = True
        vsys = getattr(scope, "vsys", None) or getattr(scope, "name", None) or "vsys1"
        if kind == "vsys":
            vsys_set.add(vsys)
        sec = getattr(rec, "kind", "") or getattr(rec, "source_path", "")
        present.add((sec, vsys))
        objs.append(PANTargetObject(sec, vsys, getattr(rec, "name", None), dict(getattr(rec, "values", {}) or {})))

    return PANTargetSnapshot(
        version=version,
        is_panorama=is_pano,
        available_vsys=frozenset(vsys_set or {"vsys1"}),
        validation_errors=bool(getattr(cfg, "extraction_issues", ())),
        objects=tuple(objs),
        present_sections=frozenset(present),
        digest=target_digest,
    )
