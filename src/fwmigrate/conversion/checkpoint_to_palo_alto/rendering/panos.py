"""Deterministic PAN-OS 11.1 .set CLI renderer for Check Point migrations."""

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re

from ..plan_dependencies import dispositions, ordered_items, require_atomic_layer_selection


_VSYS_SECTIONS = frozenset(
    {
        "address",
        "address-group",
        "service",
        "service-group",
        "schedule",
        "zone",
        "security-rule",
        "nat-rule",
    }
)


def _pan_token(value: str) -> str:
    text = "" if value is None else str(value)
    if any((ord(c) < 32 and c != "\n") or 127 <= ord(c) <= 159 or c in "\u2028\u2029" for c in text):
        raise ValueError("CLI value contains unsafe control characters")
    if re.fullmatch(r"[A-Za-z0-9_./:@+-]+", text):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def _format_path(tokens: tuple[str, ...], *, target_vsys: str, section: str) -> str:
    # Internal section identifiers are not native PAN-OS CLI paths.
    if tokens and tokens[0] in {"security-rule", "nat-rule"}:
        tokens = ("rulebase", "security" if tokens[0] == "security-rule" else "nat", "rules", *tokens[1:])
    if section in _VSYS_SECTIONS or (tokens and tokens[0] == "import"):
        full = ("set", "vsys", target_vsys, *tokens)
    else:
        full = ("set", *tokens)
    return " ".join(_pan_token(t) for t in full)


@dataclass(frozen=True, slots=True)
class RenderedPANOS:
    commands: tuple[str, ...]
    command_text: str
    command_sha256: str
    command_count: int
    report: dict


class PANSetRenderer:
    """Emit deterministic PAN-OS 11.1 .set commands; never executes live pushes."""

    def render(self, plan, *, approved_items=None) -> RenderedPANOS:
        state = dispositions(plan)
        selected = None if approved_items is None else set(approved_items)
        require_atomic_layer_selection(plan, selected)
        by_key = {item.key: item for item in plan.items}
        if selected is not None and any(
            k not in by_key or state[k] == "BLOCK" or not set(by_key[k].dependencies) <= selected
            for k in selected
        ):
            raise ValueError("Check Point to PAN-OS selection contains blocked or missing dependencies")

        commands: list[str] = []
        for item in ordered_items(plan):
            if state[item.key] != "CREATE" or (selected is not None and item.key not in selected):
                continue
            for path in item.set_paths:
                commands.append(_format_path(path, target_vsys=item.target_vsys, section=item.section))

        command_text = "\n".join(commands) + ("\n" if commands else "")
        command_sha256 = hashlib.sha256(command_text.encode("utf-8")).hexdigest()

        records = self.describe(plan, selected=selected, state=state)

        counts = {
            name: sum(r["render_disposition"] == name for r in records)
            for name in ("CREATE", "BLOCK", "NOT_APPROVED")
        }
        satisfied = counts["CREATE"]
        status = (
            "READY_WITH_MANUAL_WORK"
            if satisfied and (counts["BLOCK"] or counts["NOT_APPROVED"] or plan.findings)
            else ("READY" if satisfied else ("READY_NO_CHANGES" if not records else "BLOCKED"))
        )

        report = {
            "pair_id": "checkpoint_to_palo_alto",
            "source_vendor": "checkpoint",
            "target_vendor": "palo_alto",
            "source_scope": plan.source_scope,
            "options": plan.options,
            "plan_status": status,
            "items": records,
            "findings": [asdict(f) for f in plan.findings],
            "render_summary": counts,
            "command_count": len(commands),
            "command_sha256": command_sha256,
            "export_mode": "reviewed_offline_set",
            "deployment_available": False,
        }
        return RenderedPANOS(
            commands=tuple(commands),
            command_text=command_text,
            command_sha256=command_sha256,
            command_count=len(commands),
            report=report,
        )

    def describe(self, plan, *, selected=None, state=None):
        state = dispositions(plan) if state is None else state
        records = []
        for item in plan.items:
            row = asdict(item)
            row["settings"] = dict(item.settings)
            row["dependencies"] = list(item.dependencies)
            row["set_paths"] = [list(p) for p in item.set_paths]
            disp = state[item.key]
            if selected is not None and disp in {"CREATE"} and item.key not in selected:
                disp = "NOT_APPROVED"
            row["blockers"] = list(item.blockers or (() if disp != "BLOCK" else ("DEPENDENCY_BLOCKED",)))
            row["render_disposition"] = disp
            records.append(row)

        return records

    def write_files(self, rendered: RenderedPANOS, output) -> None:
        folder = Path(output)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "palo_alto_config.set").write_bytes(rendered.command_text.encode("utf-8"))
        (folder / "migration_report.json").write_text(
            json.dumps(rendered.report, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
