"""Deterministic FortiOS 7.4.6 CLI renderer for Check Point migrations."""

from dataclasses import asdict, dataclass
import json
from pathlib import Path

from ..plan_dependencies import dispositions, ordered_items


def _quoted(value: str) -> str:
    text = "" if value is None else str(value)
    if any((ord(c) < 32 and c != "\n") or 127 <= ord(c) <= 159 or c in "\u2028\u2029" for c in text):
        raise ValueError("CLI value contains unsafe control characters")
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


@dataclass(frozen=True, slots=True)
class RenderedFortiGate:
    commands: tuple[str, ...]
    command_text: str
    command_count: int
    report: dict


class FGCLIRenderer:
    """Emit deterministic FortiOS 7.4.6 CLI configuration; never pushes to device."""

    def render(self, plan) -> RenderedFortiGate:
        state = dispositions(plan)
        commands: list[str] = []
        for item in ordered_items(plan):
            disp = state[item.key]
            if disp not in {"CREATE", "CONFIGURE"}:
                continue
            if not item.settings:
                continue
            commands.extend((f"config {item.section}", f"edit {_quoted(item.target_name)}"))
            for key, values in item.settings:
                if not values:
                    continue
                commands.append(f"set {key} " + " ".join(_quoted(v) for v in values))
            commands.extend(("next", "end"))

        command_text = "\n".join(commands) + ("\n" if commands else "")

        records = self.describe(plan, state=state)

        counts = {
            name: sum(r["render_disposition"] == name for r in records)
            for name in ("CREATE", "CONFIGURE", "BLOCK")
        }
        satisfied = counts["CREATE"] + counts["CONFIGURE"]
        status = (
            "READY_WITH_MANUAL_WORK"
            if satisfied and (counts["BLOCK"] or plan.findings)
            else ("READY" if satisfied else ("READY_NO_CHANGES" if not records else "BLOCKED"))
        )

        report = {
            "pair_id": "checkpoint_to_fortigate",
            "source_vendor": "checkpoint",
            "target_vendor": "fortigate",
            "source_scope": plan.source_scope,
            "options": plan.options,
            "plan_status": status,
            "items": records,
            "findings": [asdict(f) for f in plan.findings],
            "render_summary": counts,
            "command_count": len(commands),
            "export_mode": "offline_conf",
            "deployment_available": False,
        }
        return RenderedFortiGate(
            commands=tuple(commands),
            command_text=command_text,
            command_count=len(commands),
            report=report,
        )

    def describe(self, plan, *, state=None):
        state = dispositions(plan) if state is None else state
        records = []
        for item in plan.items:
            row = asdict(item)
            row["settings"] = {k: list(v) for k, v in item.settings}
            row["dependencies"] = list(item.dependencies)
            disp = state[item.key]
            row["blockers"] = list(item.blockers or (() if disp != "BLOCK" else ("DEPENDENCY_BLOCKED",)))
            row["render_disposition"] = disp
            records.append(row)

        return records

    def write_files(self, rendered: RenderedFortiGate, output) -> None:
        folder = Path(output)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "fortigate_config.conf").write_bytes(rendered.command_text.encode("utf-8"))
        (folder / "migration_report.json").write_text(
            json.dumps(rendered.report, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
