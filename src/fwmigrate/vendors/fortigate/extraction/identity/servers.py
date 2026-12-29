from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_grouped_section_edits,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
    secret_present,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.identity.config import FGIdentityConfig
from fwmigrate.vendors.fortigate.model.identity.fsso import (
    FGFSSOPollingEntry,
    FGFSSOServer,
)
from fwmigrate.vendors.fortigate.model.identity.ldap import FGLDAPServer
from fwmigrate.vendors.fortigate.model.identity.radius import FGRADIUSServer
from fwmigrate.vendors.fortigate.model.identity.tacacs import FGTACACSServer


def extract_ldap_servers(index: SectionIndex, config: FGIdentityConfig) -> None:
    path = "user ldap"
    for source, edits in iter_grouped_section_edits(index, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(evaluation, model_type=FGLDAPServer, name=source.edit.name, vdom=source.vdom,
                                     secret_flags={"password": "password_configured"}, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        config.ldap_servers.append(FGLDAPServer(**values))


def extract_radius_servers(index: SectionIndex, config: FGIdentityConfig) -> None:
    path = "user radius"
    for source, edits in iter_grouped_section_edits(index, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(
            evaluation, model_type=FGRADIUSServer, name=source.edit.name, vdom=source.vdom,
            field_map={"class": "radius_class"},
            secret_flags={"secret": "secret_configured", "secondary-secret": "secondary_secret_configured",
                          "tertiary-secret": "tertiary_secret_configured"},
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["raw_extra"].pop("rsso-secret", None)
        config.radius_servers.append(FGRADIUSServer(**values))


def extract_tacacs_servers(index: SectionIndex, config: FGIdentityConfig) -> None:
    path = "user tacacs+"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGTACACSServer, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["secret_configured"] = secret_present(source.edit, "key")
        values["secondary_secret_configured"] = secret_present(source.edit, "secondary-key")
        values["tertiary_secret_configured"] = secret_present(source.edit, "tertiary-key")
        for secret_key in ("key", "secondary-key", "tertiary-key"):
            values["raw_extra"].pop(secret_key, None)
        config.tacacs_servers.append(FGTACACSServer(**values))


def extract_fsso_servers(index: SectionIndex, config: FGIdentityConfig) -> None:
    path = "user fsso"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFSSOServer, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["password_configured"] = any(
            secret_present(source.edit, key)
            for key in ("password", "password2", "password3", "password4", "password5")
        )
        for secret_key in ("password", "password2", "password3", "password4", "password5"):
            values["raw_extra"].pop(secret_key, None)
        config.fsso_servers.append(FGFSSOServer(**values))


def extract_fsso_pollings(index: SectionIndex, config: FGIdentityConfig) -> None:
    path = "user fsso-polling"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFSSOPollingEntry, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        assign_numeric_id(values, source.edit.name)
        values["password_configured"] = secret_present(source.edit, "password")
        values["raw_extra"].pop("password", None)
        config.fsso_polling_entries.append(FGFSSOPollingEntry(**values))
