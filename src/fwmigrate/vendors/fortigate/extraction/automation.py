from __future__ import annotations

from ..model.automation import FGAutomationAction, FGAutomationStitch, FGAutomationStitchAction, FGAutomationTrigger
from .common import evaluate_edit, get_child_config, iter_section_edits


_SENSITIVE_ACTION_FIELDS = ("script", "http_url", "http_headers", "http_body", "email_body", "email_to", "email_from", "email_subject", "uri", "message", "aws_api_key", "alicloud_access_key_secret")


def _value(values, key):
    return values.get(key, values.get(key.replace("_", "-")))


def extract_automation(tree, config) -> None:
    for source in iter_section_edits(tree, "system automation-trigger"):
        evaluation = evaluate_edit("system automation-trigger", source.edit)
        values = dict(evaluation.values)
        field_cfg = get_child_config(source.edit, "fields")
        fields = []
        if field_cfg is not None:
            fields = [dict(evaluate_edit("system automation-trigger fields", edit).values, id=edit.name) for edit in field_cfg.edits]
        config.automation_triggers.append(FGAutomationTrigger(
            name=source.edit.name, vdom=source.vdom, trigger_type=_value(values, "trigger_type"),
            event_type=_value(values, "event_type"), fields=fields, values=values,
            explicit_fields=set(evaluation.explicit_fields), cli_scope=source.cli_scope,
        ))

    for source in iter_section_edits(tree, "system automation-action"):
        evaluation = evaluate_edit("system automation-action", source.edit)
        values = dict(evaluation.values)
        presence = {}
        for field in _SENSITIVE_ACTION_FIELDS:
            val = values.pop(field, values.pop(field.replace("_", "-"), None))
            presence[field] = bool(val)
        headers_cfg = get_child_config(source.edit, "http-headers")
        headers = [{"id": edit.name, "configured": bool(edit.commands)} for edit in headers_cfg.edits] if headers_cfg is not None else []
        presence["http_headers"] = presence["http_headers"] or bool(headers)
        config.automation_actions.append(FGAutomationAction(
            name=source.edit.name, vdom=source.vdom, action_type=_value(values, "action_type"),
            status=_value(values, "status"), delay=_value(values, "delay"),
            script_configured=presence["script"], http_url_configured=presence["http_url"],
            http_headers_configured=presence["http_headers"], http_body_configured=presence["http_body"],
            http_headers=headers,
            email_to_configured=presence["email_to"], email_subject_configured=presence["email_subject"],
            email_from_configured=presence["email_from"], uri_configured=presence["uri"],
            aws_api_key_configured=presence["aws_api_key"],
            alicloud_access_key_secret_configured=presence["alicloud_access_key_secret"],
            values=values, explicit_fields=set(evaluation.explicit_fields), cli_scope=source.cli_scope,
        ))

    for source in iter_section_edits(tree, "system automation-stitch"):
        evaluation = evaluate_edit("system automation-stitch", source.edit)
        values = dict(evaluation.values)
        action_cfg = get_child_config(source.edit, "actions")
        actions = []
        if action_cfg is not None:
            for order, edit in enumerate(action_cfg.edits):
                child_eval = evaluate_edit("system automation-stitch actions", edit)
                action_values = child_eval.values
                actions.append(FGAutomationStitchAction(
                    id=int(edit.name) if edit.name.isdigit() else None,
                    action=action_values.get("action", edit.name), required=action_values.get("required"),
                    delay=action_values.get("delay"), order=order,
                ))
        config.automation_stitches.append(FGAutomationStitch(
            name=source.edit.name, vdom=source.vdom, status=_value(values, "status"),
            trigger=_value(values, "trigger"), actions=actions, values=values,
            explicit_fields=set(evaluation.explicit_fields), cli_scope=source.cli_scope,
        ))
