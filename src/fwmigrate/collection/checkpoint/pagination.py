"""Check Point Management API pagination and inline layer collection helpers."""

from __future__ import annotations


from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes
from fwmigrate.vendors.checkpoint.loader import validate_pagination
from fwmigrate.vendors.checkpoint.models import (
    CheckPointResponse,
    CollectionCompletenessRecord,
    CollectionStatus as CPStatus,
    collection_status_is_success,
)

from ..contracts import CollectionError, CollectionPart

from .client import _classify_management_error, _management_error_code, post_with_retry


def _collect_command(self, session, base, command, spec, selector, bundle, parts, options, layer_states,
                     parent_layer_uid=None, parent_rule_uid=None, seen_inline=None):
    if not str(command).startswith("show-"):
        raise CollectionError(f"Only read-only show-* commands are permitted, got {command!r}.")
    offset = 0
    scope = self._response_scope(spec, options, selector, bundle)
    operation_key = self._operation_key(command, scope)
    page_records = []
    inline_entries = []
    seen_inline = set() if seen_inline is None else seen_inline
    if command == "show-access-rulebase" and selector:
        identity = self._layer_identity(scope.get("domain"), selector[1], bundle)
        if identity:
            layer_states[identity] = "in_progress"
    for page in range(100):
        payload = {"limit": min(spec.page_limit, spec.max_page_limit), "offset": offset} if spec.pagination_required else {}
        if spec.details_level_full:
            payload["details-level"] = "full"
        if spec.use_object_dictionary and self._supports_api_version(
            getattr(session, "_fwmigrate_api_version", None),
            spec.object_dictionary_min_api_version or spec.minimum_api_version or "1.8",
        ):
            payload["use-object-dictionary"] = True
        if isinstance(selector, dict):
            payload.update({key: value for key, value in selector.items() if not key.startswith("_")})
        elif selector:
            payload[selector[0]] = selector[1]
        try:
            reauth_fn = getattr(self, "_reauth_session", None)
            response = post_with_retry(
                session,
                base + command,
                payload,
                timeout=(15, 60),
                max_retries=options.get("_max_retries", 2),
                base_delay=options.get("_retry_delay", 0.05),
                reauth_fn=(lambda _s: reauth_fn(options)) if reauth_fn and options.get("host") else None,
            )
            if len(response.content) > 10_000_000:
                raise CollectionError("Check Point response exceeds the size limit.")
            data = response.json()
            if not isinstance(data, dict) or spec.expected_response_shape not in data:
                raise CollectionError("Check Point returned an unexpected response shape.")
            items = data[spec.expected_response_shape]
            if not isinstance(items, list):
                raise CollectionError("Check Point returned an unexpected item list.")
            if spec.pagination_required and (
                any(data.get(key) is None for key in ("from", "to", "total"))
                or any(not isinstance(data.get(key), int) or isinstance(data.get(key), bool) for key in ("from", "to", "total"))
            ):
                raise CollectionError("Check Point paginated response is missing native pagination metadata.")
            status = CPStatus.SUCCESS_WITH_DATA if items else CPStatus.SUCCESS_EMPTY
            response_scope = {key: value for key, value in scope.items() if key != "parent_rule_uid"}
            record = CheckPointResponse(command=command, data=sanitize_source_attributes(data), **response_scope,
                                        scope_type=spec.scope_type.lower(),
                                        parent_layer_uid=parent_layer_uid,
                                        parent_rule_uid=scope.get("parent_rule_uid") or parent_rule_uid,
                                        collection_status=status, object_count=len(items),
                                        from_index=data.get("from"), to_index=data.get("to"), total=data.get("total"),
                                        expected_response_shape=spec.expected_response_shape)
            bundle.responses.append(record)
            page_records.append(record)
            inline_entries.extend(items)
            to_index = data.get("to")
            if spec.pagination_required:
                valid, _ = validate_pagination(page_records, require_complete=False)
                if not valid:
                    raise CollectionError("Check Point pagination metadata is inconsistent.")
            if not spec.pagination_required or to_index >= data["total"]:
                valid, pagination_reason = validate_pagination(page_records)
                total_objects = sum(page.object_count or 0 for page in page_records)
                op_status = CPStatus.SUCCESS_WITH_DATA if total_objects > 0 else CPStatus.SUCCESS_EMPTY
                if not valid:
                    bundle.collection_completeness[operation_key] = CollectionCompletenessRecord(
                        command=command, status=CPStatus.API_ERROR, complete=False,
                        object_count=total_objects,
                        error_message=pagination_reason or "Pagination metadata is inconsistent.",
                        **scope,
                    )
                    parts.append(CollectionPart(command, CPStatus.API_ERROR.value, False, total_objects))
                    if command == "show-access-rulebase" and selector and identity:
                        layer_states[identity] = "failed"
                elif command == "show-access-rulebase":
                    if identity:
                        layer_states[identity] = "complete"
                    parent_record = CollectionCompletenessRecord(
                        command=command, status=op_status, complete=True,
                        object_count=total_objects, **scope,
                    )
                    bundle.collection_completeness[operation_key] = parent_record
                    root_uid = next((item.data.get("uid") for item in page_records if item.data.get("uid")), None)
                    inline_complete = True
                    for rule in self._inline_references(inline_entries):
                        reference = rule.get("inline-layer")
                        child = self._inline_layer(reference, bundle, scope.get("domain"))
                        parent = (root_uid, rule.get("uid"))
                        if child is None:
                            self._record_unresolved_inline(command, spec, reference, parent, scope, bundle, parts)
                            inline_complete = False
                            continue
                        child_uid, child_name = child
                        child_identity = self._layer_identity(scope.get("domain"), child_uid or child_name, bundle)
                        encoded_parent = f"inline-parent:{root_uid or ''}:{rule.get('uid') or ''}"
                        for item in bundle.responses:
                            if item.command == command and item.layer == child_name and encoded_parent not in item.collection_warnings:
                                item.collection_warnings.append(encoded_parent)
                        if child_identity:
                            state = layer_states.get(child_identity)
                            if state in {"in_progress", "complete"}:
                                continue
                            if state == "failed":
                                inline_complete = False
                                continue
                            layer_states[child_identity] = "in_progress"
                        if not child_name:
                            self._record_unresolved_inline(command, spec, reference, parent, scope, bundle, parts)
                            inline_complete = False
                            continue
                        before = len(bundle.responses)
                        self._collect_command(session, base, command, spec, ("name", child_name), bundle, parts, options, layer_states,
                                              parent_layer_uid=root_uid, parent_rule_uid=rule.get("uid"), seen_inline=seen_inline)
                        if child_identity:
                            child_records = [item for item in bundle.responses[before:] if item.command == command]
                            child_ok = bool(child_records) and all(
                                collection_status_is_success(item.collection_status) for item in child_records
                            )
                            layer_states[child_identity] = "complete" if child_ok else "failed"
                            if not child_ok:
                                inline_complete = False
                        # The original response keeps the first parent; every parent edge is
                        # retained in collection_warnings without duplicate pagination pages.
                        if child_identity:
                            encoded_parent = f"inline-parent:{root_uid or ''}:{rule.get('uid') or ''}"
                            for item in bundle.responses:
                                if item.command == command and item.layer == child_name and encoded_parent not in item.collection_warnings:
                                    item.collection_warnings.append(encoded_parent)
                        # Response pages remain unique by layer for pagination grouping.
                        # Keep every shared-layer parent edge in the existing evidence field.
                    if not inline_complete:
                        parent_record.complete = False
                        parent_record.error_message = "One or more inline layers failed or could not be resolved."
                        if identity:
                            layer_states[identity] = "failed"
                    parts.append(CollectionPart(
                        command,
                        op_status.value if inline_complete else CPStatus.API_ERROR.value,
                        inline_complete,
                        total_objects,
                    ))
                else:
                    bundle.collection_completeness[operation_key] = CollectionCompletenessRecord(
                        command=command, status=op_status, complete=True,
                        object_count=total_objects, **scope,
                    )
                    parts.append(CollectionPart(command, op_status.value, True, total_objects))
                return
            if not items:
                raise CollectionError("Check Point pagination stopped early.")
            offset = to_index
        except Exception as exc:
            status = _classify_management_error(exc)
            error_code = _management_error_code(exc)
            bundle.responses.append(CheckPointResponse(
                command=command, data={}, collection_status=status,
                collection_error_code=error_code,
                error="Collection request failed.", **scope,
            ))
            parts.append(CollectionPart(command, status.value, False))
            bundle.collection_completeness[operation_key] = CollectionCompletenessRecord(
                command=command, status=status, complete=False,
                error_code=error_code, error_message="Collection request failed.", **scope,
            )
            if command == "show-access-rulebase" and selector:
                identity = self._layer_identity(scope.get("domain"), selector[1], bundle)
                if identity:
                    layer_states[identity] = "failed"
            return
    parts.append(CollectionPart(command, CPStatus.API_ERROR.value, False))
    bundle.collection_completeness[operation_key] = CollectionCompletenessRecord(command=command, status=CPStatus.API_ERROR, complete=False, error_message="Pagination page limit exceeded.", **scope)


def _inline_references(rulebase):
    result = []
    def walk(value):
        if isinstance(value, dict):
            if str(value.get("type", "")).lower() == "access-rule" and value.get("inline-layer"):
                result.append(value)
            for child in value.values():
                if isinstance(child, (dict, list)): walk(child)
        elif isinstance(value, list):
            for child in value: walk(child)
    walk(rulebase)
    return result


def _inline_layer(reference, bundle, domain=None):
    if isinstance(reference, dict):
        if reference.get("name"):
            return str(reference.get("uid") or ""), str(reference["name"])
        uid = reference.get("uid")
    else:
        uid = reference if reference else None
    key = uid
    if not key:
        return None
    matches = []
    for response in bundle.responses:
        if response.command == "show-access-layers":
            for layer in response.data.get("objects", []):
                if (isinstance(layer, dict) and (layer.get("uid") == key or layer.get("name") == key)
                        and (domain is None or response.domain in (None, domain))):
                    matches.append((str(layer.get("uid") or ""), str(layer.get("name") or "") or None))
    unique = list(dict.fromkeys(matches))
    return unique[0] if len(unique) == 1 else None


def _layer_identity(domain, reference, bundle):
    resolved = _inline_layer(reference, bundle, domain)
    if resolved and resolved[0]:
        return (domain or "global", "uid", resolved[0])
    if isinstance(reference, dict):
        uid, name = reference.get("uid"), reference.get("name")
    else:
        uid, name = None, reference
    value = uid or name or reference
    return (domain or "global", "name", str(value).casefold()) if value else None


def _record_unresolved_inline(self, command, spec, reference, parent, scope, bundle, parts):
    label = reference.get("uid") if isinstance(reference, dict) else reference
    operation_scope = dict(scope)
    operation_scope["layer"] = f"unresolved-inline:{label or 'unknown'}"
    key = self._operation_key(command, operation_scope)
    message = "Inline access layer could not be resolved from the scoped access-layer inventory."
    bundle.collection_completeness[key] = CollectionCompletenessRecord(
        command=command, status=CPStatus.NOT_ATTEMPTED, complete=False,
        error_message=message, **operation_scope,
    )
    parts.append(CollectionPart(command, CPStatus.NOT_ATTEMPTED.value, False))
