from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    child_config_blocks,
    group_config_edits,
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import evaluate_nodes
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.automation.config import FGAutomationConfig
from fwmigrate.vendors.fortigate.model.automation.stitch import (
    FGAutomationAction,
    FGAutomationStitch,
    FGAutomationStitchAction,
    FGAutomationTrigger,
)
from fwmigrate.vendors.fortigate.security.extraction import sanitize_source_attributes

_SENSITIVE_ACTION_FIELDS = ("script", "http_url", "http_headers", "http_body", "email_body", "email_to", "email_from", "email_subject", "uri", "message", "aws_api_key", "alicloud_access_key_secret")


def _value(values, key):
    return values.get(key, values.get(key.replace("_", "-")))


def _context(evaluation, source, model_type):
    fields = source_model_kwargs(
        evaluation, model_type=model_type, source_scope=source.source_scope,
        source_key=source.edit.name, source_parents=source.parent_objects,
    )
    return {key: fields[key] for key in ("source_scope", "source_key", "source_parents", "unset_fields") if key in fields}


def extract_automation_configuration(index: SectionIndex, config: FGAutomationConfig) -> None:
    for source, edits in iter_grouped_section_edits(index, "system automation-trigger"):
        evaluation = evaluate_nodes("system automation-trigger", edits)
        values = dict(evaluation.values)
        field_edits = group_config_edits(child_config_blocks(edits, "fields"))
        fields = []
        if field_edits:
            fields = [
                dict(sanitize_source_attributes(
                    evaluate_nodes("system automation-trigger fields", matching).values,
                    preserve_keys=True,
                ), id=name)
                for name, matching in field_edits.items()
            ]
        config.automation_triggers.append(FGAutomationTrigger(
            **_context(evaluation, source, FGAutomationTrigger),
            name=source.edit.name, vdom=source.vdom, trigger_type=_value(values, "trigger_type"),
            event_type=_value(values, "event_type"), fields=fields,
            values=sanitize_source_attributes(values, preserve_keys=True),
            explicit_fields=set(evaluation.explicit_fields), cli_scope=source.cli_scope,
        ))

    for source, edits in iter_grouped_section_edits(index, "system automation-action"):
        evaluation = evaluate_nodes("system automation-action", edits)
        values = dict(evaluation.values)
        presence = {}
        for field in _SENSITIVE_ACTION_FIELDS:
            val = values.pop(field, values.pop(field.replace("_", "-"), None))
            presence[field] = bool(val)
        header_edits = group_config_edits(child_config_blocks(edits, "http-headers"))
        headers = [{"id": name, "configured": any(edit.commands for edit in matching)}
                   for name, matching in header_edits.items()]
        presence["http_headers"] = presence["http_headers"] or bool(headers)
        config.automation_actions.append(FGAutomationAction(
            **_context(evaluation, source, FGAutomationAction),
            name=source.edit.name, vdom=source.vdom, action_type=_value(values, "action_type"),
            status=_value(values, "status"), delay=_value(values, "delay"),
            script_configured=presence["script"], http_url_configured=presence["http_url"],
            http_headers_configured=presence["http_headers"], http_body_configured=presence["http_body"],
            http_headers=headers,
            email_to_configured=presence["email_to"], email_subject_configured=presence["email_subject"],
            email_from_configured=presence["email_from"], uri_configured=presence["uri"],
            aws_api_key_configured=presence["aws_api_key"],
            alicloud_access_key_secret_configured=presence["alicloud_access_key_secret"],
            values=sanitize_source_attributes(values, preserve_keys=True),
            explicit_fields=set(evaluation.explicit_fields), cli_scope=source.cli_scope,
        ))

    for source, edits in iter_grouped_section_edits(index, "system automation-stitch"):
        evaluation = evaluate_nodes("system automation-stitch", edits)
        values = dict(evaluation.values)
        action_edits = group_config_edits(child_config_blocks(edits, "actions"))
        actions = []
        if action_edits:
            for order, (name, matching) in enumerate(action_edits.items()):
                child_eval = evaluate_nodes("system automation-stitch actions", matching)
                action_values = child_eval.values
                actions.append(FGAutomationStitchAction(
                    id=int(name) if name.isdigit() else None,
                    action=action_values.get("action", name), required=action_values.get("required"),
                    delay=action_values.get("delay"), order=order,
                ))
        config.automation_stitches.append(FGAutomationStitch(
            **_context(evaluation, source, FGAutomationStitch),
            name=source.edit.name, vdom=source.vdom, status=_value(values, "status"),
            trigger=_value(values, "trigger"), actions=actions,
            values=sanitize_source_attributes(values, preserve_keys=True),
            explicit_fields=set(evaluation.explicit_fields), cli_scope=source.cli_scope,
        ))
