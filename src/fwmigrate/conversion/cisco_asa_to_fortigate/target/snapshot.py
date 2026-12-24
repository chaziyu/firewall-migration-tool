"""FortiOS 7.4.6 target configuration snapshot ingestion (read-only, canonical)."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import Any


@dataclass(frozen=True, slots=True)
class FortiGateTargetObject:
    section: str
    vdom: str
    name: str | None
    values: dict[str, Any] = field(default_factory=dict)
    cli_scope: str = "vdom"


@dataclass(frozen=True, slots=True)
class FortiGateTargetSnapshot:
    """Canonical representation of an existing FortiGate target configuration."""

    version: str | None
    vdom_mode: str | None
    validation_errors: bool
    system_settings: dict[str, dict[str, Any]]
    objects: tuple[FortiGateTargetObject, ...]
    present_sections: frozenset[tuple[str, str]]
    digest: str | None = None

    def objects_in(self, section: str, vdom: str, *, include_global: bool = False) -> tuple[FortiGateTargetObject, ...]:
        return tuple(
            obj
            for obj in self.objects
            if obj.section == section
            and obj.name is not None
            and (obj.vdom == vdom or (include_global and obj.cli_scope == "global"))
        )

    def section_is_known(self, section: str, vdom: str) -> bool:
        return (section, vdom) in self.present_sections or (section, "global") in self.present_sections


def canonical_tokens(key: str, value: Any) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(str(v) for v in value)
    if key in {"subnet", "ip", "dst", "start", "end"}:
        return tuple(str(value).split())
    return (str(value),)


def canonical_semantic_fingerprint(section: str, settings: dict[str, tuple[str, ...]]) -> tuple[Any, ...]:
    """Build a canonical semantic fingerprint ignoring comments/UUIDs."""
    normalized: list[tuple[str, tuple[str, ...]]] = []
    for k in sorted(settings):
        if k in {"uuid", "comment", "comments", "name", "status"}:
            continue
        vals = tuple(str(x) for x in settings[k])
        if k in {"subnet", "dst"} and len(vals) == 2:
            try:
                net = ip_network(f"{vals[0]}/{vals[1]}", strict=False)
                vals = (str(net.network_address), str(net.netmask))
            except ValueError:
                pass
        elif k in {"ip6"} and len(vals) == 1:
            try:
                vals = (str(ip_network(vals[0], strict=False)),)
            except ValueError:
                pass
        elif k in {"start-ip", "end-ip", "startip", "endip", "extip", "mappedip"} and len(vals) == 1:
            try:
                vals = (str(ip_address(vals[0])),)
            except ValueError:
                pass
        elif k in {"member"}:
            vals = tuple(sorted(vals))
        normalized.append((k, vals))
    return (section, tuple(normalized))


def build_target_snapshot(target: Any | None, *, target_digest: str | None = None) -> FortiGateTargetSnapshot | None:
    """Ingest either an extracted FortiGate analysis or a structured snapshot dict."""
    if target is None:
        return None
    if isinstance(target, FortiGateTargetSnapshot):
        return target

    if isinstance(target, dict):
        version = target.get("version") or "7.4.6"
        vdom_mode = target.get("vdom_mode", "no-vdom")
        validation_errors = bool(target.get("validation_errors", False))
        sys_settings = {str(k): dict(v) for k, v in (target.get("system_settings") or {}).items()}
        objs: list[FortiGateTargetObject] = []
        present: set[tuple[str, str]] = set()
        for sec in target.get("present_sections", ()) or ():
            if isinstance(sec, (list, tuple)) and len(sec) == 2:
                present.add((str(sec[0]), str(sec[1])))
        for entry in target.get("objects", ()) or ():
            section = str(entry["section"])
            vdom = str(entry.get("vdom", "root"))
            name = entry.get("name")
            cli_scope = str(entry.get("cli_scope", "global" if vdom == "global" else "vdom"))
            vals = dict(entry.get("values") or {})
            present.add((section, vdom))
            objs.append(FortiGateTargetObject(section, vdom, name, vals, cli_scope))
        return FortiGateTargetSnapshot(
            version=version,
            vdom_mode=vdom_mode,
            validation_errors=validation_errors,
            system_settings=sys_settings,
            objects=tuple(objs),
            present_sections=frozenset(present),
            digest=target_digest or target.get("digest"),
        )

    # Extracted FortiGate analysis object (accessed structurally without importing vendor class)
    extracted = getattr(target, "extracted", None)
    if extracted is None:
        raise ValueError("Unsupported target snapshot type")
    records = tuple(getattr(extracted, "source_objects", ()) or ())
    meta = getattr(extracted, "source_metadata", None)
    version = getattr(meta, "fortios_version", None) if meta is not None else None
    validation = getattr(target, "validation", None)
    val_issues = tuple(getattr(validation, "issues", ()) or ())
    validation_errors = any(getattr(i, "severity", None) == "error" for i in val_issues)

    vdom_mode = "no-vdom"
    sys_settings: dict[str, dict[str, Any]] = {}
    objs = []
    present = set()
    for rec in records:
        section = getattr(rec, "source_path", "")
        vdom = getattr(rec, "vdom", None) or "root"
        cli_scope = getattr(rec, "cli_scope", "vdom") or "vdom"
        name = getattr(rec, "object_name", None)
        vals = dict(getattr(rec, "values", {}) or {})
        present.add((section, vdom))
        if section == "system global":
            vdom_mode = vals.get("vdom-mode", vdom_mode)
        if section == "system settings":
            sys_settings[vdom] = vals
        objs.append(FortiGateTargetObject(section, vdom, name, vals, cli_scope))

    return FortiGateTargetSnapshot(
        version=version,
        vdom_mode=vdom_mode,
        validation_errors=validation_errors,
        system_settings=sys_settings,
        objects=tuple(objs),
        present_sections=frozenset(present),
        digest=target_digest,
    )
