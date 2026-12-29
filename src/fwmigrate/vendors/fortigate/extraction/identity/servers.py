from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit,
    evaluate_edit_sequence,
    iter_grouped_section_edits,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _assign_numeric_id,
    _secret_present,
)
from fwmigrate.vendors.fortigate.model.identity.fsso import (
    FGFSSOPollingEntry,
    FGFSSOServer,
)
from fwmigrate.vendors.fortigate.model.identity.ldap import FGLDAPServer
from fwmigrate.vendors.fortigate.model.identity.radius import FGRADIUSServer
from fwmigrate.vendors.fortigate.model.identity.tacacs import FGTACACSServer


def _extract_ldap_servers(tree, config):
    path = "user ldap"
    for source, edits in iter_grouped_section_edits(tree, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(evaluation, model_type=FGLDAPServer, name=source.edit.name, vdom=source.vdom,
                                     secret_flags={"password": "password_configured"}, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        config.identity.ldap_servers.append(FGLDAPServer(**values))


def _extract_radius_servers(tree, config):
    path = "user radius"
    for source, edits in iter_grouped_section_edits(tree, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(
            evaluation, model_type=FGRADIUSServer, name=source.edit.name, vdom=source.vdom,
            field_map={"class": "radius_class"},
            secret_flags={"secret": "secret_configured", "secondary-secret": "secondary_secret_configured",
                          "tertiary-secret": "tertiary_secret_configured"},
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["raw_extra"].pop("rsso-secret", None)
        config.identity.radius_servers.append(FGRADIUSServer(**values))


def _extract_tacacs_servers(tree, config):
    path = "user tacacs+"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGTACACSServer, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["secret_configured"] = _secret_present(source.edit, "key")
        values["secondary_secret_configured"] = _secret_present(source.edit, "secondary-key")
        values["tertiary_secret_configured"] = _secret_present(source.edit, "tertiary-key")
        for secret_key in ("key", "secondary-key", "tertiary-key"):
            values["raw_extra"].pop(secret_key, None)
        config.identity.tacacs_servers.append(FGTACACSServer(**values))


def _extract_fsso_servers(tree, config):
    path = "user fsso"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFSSOServer, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["password_configured"] = any(
            _secret_present(source.edit, key)
            for key in ("password", "password2", "password3", "password4", "password5")
        )
        for secret_key in ("password", "password2", "password3", "password4", "password5"):
            values["raw_extra"].pop(secret_key, None)
        config.identity.fsso_servers.append(FGFSSOServer(**values))


def _extract_fsso_pollings(tree, config):
    path = "user fsso-polling"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFSSOPollingEntry, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        _assign_numeric_id(values, source.edit.name)
        values["password_configured"] = _secret_present(source.edit, "password")
        values["raw_extra"].pop("password", None)
        config.identity.fsso_polling_entries.append(FGFSSOPollingEntry(**values))
