from __future__ import annotations

from typing import Any

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.config import FGObjectConfig
from fwmigrate.vendors.fortigate.model.objects.schedule import (
    FGOneTimeSchedule,
    FGRecurringSchedule,
    FGScheduleGroup,
)


def extract_schedules(index: SectionIndex, config: FGObjectConfig) -> None:
    _extract(index, "firewall schedule group", FGScheduleGroup, config.schedule_groups, {"member": "members"})
    _extract(index, "firewall schedule onetime", FGOneTimeSchedule, config.one_time_schedules)
    _extract(index, "firewall schedule recurring", FGRecurringSchedule, config.recurring_schedules, {"day": "days"})


def _extract(index: SectionIndex, section_path: str, model_type: type[Any], destination: list[Any], field_map: dict[str, str] | None = None) -> None:
    for source, edits in iter_grouped_section_edits(index, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)
        destination.append(model_type(**source_model_kwargs(
            evaluation,
            model_type=model_type,
            name=source.edit.name,
            vdom=source.vdom,
            field_map=field_map,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)))
