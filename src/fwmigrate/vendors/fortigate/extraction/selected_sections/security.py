"""FortiGate selected section extractors (security)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ...model._collections import COLLECTION_DOMAINS, collection_at
from ...model.security.antivirus import FGAntivirusProfile, FGAntivirusSettings, FGAVProtocolConfig
from ...model.security.web_filter import FGWebFilterOverrideSettings, FGWebFilterProfile, FGWebFilterFTGDFilter, FGWebFilterFTGDSettings, FGURLFilterTable, FGURLFilterEntry
from ...model.security.dns_filter import FGDNSDomainSettings, FGDNSFortiGuardSettings, FGDNSDomainFilterTable, FGDNSDomainFilterEntry, FGDNSFilterProfile, FGDNSFilterFTGDFilter
from ...model.security.application_control import FGApplicationList, FGApplicationListEntry
from ...model.security.file_filter import FGFileFilterProfile, FGFileFilterRule
from ...model.security.voip import FGVoIPProfile, FGSIPSettings
from ...model.security.waf import FGWAFProfile, FGWAFChild
from ...model.security.ssl_ssh import FGSSLSSHProfile, FGSSLSSHProtocolConfig, FGSSLSSHExemption
from ...model.logging.threat_weight import FGLogThreatWeight, FGThreatWeightLevel, FGThreatWeightIPS, FGThreatWeightMalware, FGThreatWeightCategoryEntry
from ...model.firewall.local_in import FGLocalInPolicy
from ...model.security.web_filter import FGWebFilterWebSettings
from ...model.security.icap import FGICAPProfile, FGICAPHeader
from ...model.identity.endpoint import FGFCTEMSEntry
from ...model.certificates.ssh import FGSSHSetting, FGSSHLocalCredential
from ...nodes import ConfigNode
from ...security.extraction import sanitize_source_attributes
from ...model.common.scope import source_scope
from ..common import (
    combine_source_edits, evaluate_config, evaluate_edit, evaluate_edit_sequence, get_child_config,
    iter_grouped_section_edits, iter_section_configs, iter_section_edits, source_model_kwargs,
)

if TYPE_CHECKING:
    pass


from .shared import (
    _assign_numeric_id,
    _secret_present,
)


def _extract_antivirus_settings(tree, config):
    path = "antivirus settings"
    groups = {}
    for source in iter_section_configs(tree, path):
        groups.setdefault((source.cli_scope, source.vdom), []).append(source.config)
    combined_configs = []
    for (cli_scope, vdom), blocks in groups.items():
        combined = ConfigNode(name=path, commands=[command for block in blocks for command in block.commands])
        combined_configs.append(combined)
        evaluation = evaluate_config(path, combined)
        values = source_model_kwargs(evaluation, model_type=FGAntivirusSettings, vdom=vdom, source_scope=source_scope(cli_scope, vdom))
        values["unset_fields"] = set(evaluation.unset_fields)
        config.security.antivirus_settings.append(FGAntivirusSettings(**values))

def _extract_numbered_policies(tree, config, path: str, destination: str, model_type):
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(
            evaluation, model_type=model_type, vdom=source.vdom,
            field_map={"policyid": "policy_id"},
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        if values.get("policy_id") is None:
            _assign_numeric_id(values, source.edit.name, "policy_id")
        collection_at(config, (COLLECTION_DOMAINS[destination], destination)).append(model_type(**values))

def _extract_antivirus_profiles(tree, config):
    path = "antivirus profile"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGAntivirusProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        protocols = []
        for proto in ("http", "ftp", "imap", "pop3", "smtp", "mapi", "nntp", "cifs", "ssh"):
            child = get_child_config(source.edit, proto)
            if child is not None:
                child_eval = evaluate_config(f"{path} {proto}", child)
                child_values = source_model_kwargs(child_eval, model_type=FGAVProtocolConfig)
                child_values["protocol"] = proto
                protocols.append(FGAVProtocolConfig(**child_values))
        values["protocols"] = protocols
        config.security.antivirus_profiles.append(FGAntivirusProfile(**values))

def _extract_webfilter_profiles(tree, config):
    path = "webfilter profile"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGWebFilterProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        web_child = get_child_config(source.edit, "web")
        if web_child is not None:
            web_eval = evaluate_config(f"{path} web", web_child)
            values["web_settings"] = FGWebFilterWebSettings(**source_model_kwargs(
                web_eval, model_type=FGWebFilterWebSettings, vdom=source.vdom,
                source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name))
            for key, target in (
                ("urlfilter-table", "urlfilter_table"),
                ("block-invalid-url", "block_invalid_url"),
                ("safe-search", "safe_search"),
                ("youtube-restrict", "youtube_restrict"),
            ):
                if key in web_eval.values:
                    values[target] = web_eval.values[key]
                    values["explicit_fields"].add(target)
        override = get_child_config(source.edit, "override")
        if override is not None:
            values["override_settings"] = FGWebFilterOverrideSettings(**source_model_kwargs(
                evaluate_config(f"{path} override", override), model_type=FGWebFilterOverrideSettings,
            ))
        ftgd_child = get_child_config(source.edit, "ftgd-wf")
        if ftgd_child is not None:
            ftgd_eval = evaluate_config(f"{path} ftgd-wf", ftgd_child)
            settings = source_model_kwargs(
                ftgd_eval,
                model_type=FGWebFilterFTGDSettings,
                field_map={"ovrd": "overrides"},
            )
            values["ftgd_wf"] = FGWebFilterFTGDSettings(**settings)
            for key, target in (("options", "ftgd_options"), ("ovrd", "ftgd_ovrd")):
                if key in ftgd_eval.values:
                    values[target] = ftgd_eval.values[key]
                    values["explicit_fields"].add(target)
            filters_child = get_child_config(ftgd_child, "filters")
            if filters_child is not None:
                values["ftgd_filters"] = []
                for edit in filters_child.edits:
                    child_eval = evaluate_edit(f"{path} ftgd-wf filters", edit)
                    child_values = source_model_kwargs(child_eval, model_type=FGWebFilterFTGDFilter)
                    _assign_numeric_id(child_values, edit.name)
                    values["ftgd_filters"].append(FGWebFilterFTGDFilter(**child_values))
        config.security.web_filter_profiles.append(FGWebFilterProfile(**values))

def _extract_icap_profiles(tree, config):
    path = "icap profile"
    for source in iter_section_edits(tree, path):
        values = source_model_kwargs(
            evaluate_edit(path, source.edit), model_type=FGICAPProfile,
            name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        headers = get_child_config(source.edit, "icap-headers")
        if headers is not None:
            values["headers"] = []
            for edit in headers.edits:
                child = source_model_kwargs(
                    evaluate_edit(f"{path} icap-headers", edit), model_type=FGICAPHeader,
                )
                _assign_numeric_id(child, edit.name)
                values["headers"].append(FGICAPHeader(**child))
        config.security.icap_profiles.append(FGICAPProfile(**values))

def _extract_fctems(tree, config):
    path = "endpoint-control fctems"
    for source in iter_section_edits(tree, path):
        values = source_model_kwargs(
            evaluate_edit(path, source.edit), model_type=FGFCTEMSEntry,
            source_scope=source.source_scope, source_key=source.edit.name, source_parents=source.parent_objects,
            secret_flags={"cloud-authentication-access-key": "access_key_configured"},
        )
        _assign_numeric_id(values, source.edit.name)
        values["source_has_content"] = bool(source.edit.commands or source.edit.children)
        config.identity.forticlient_ems_entries.append(FGFCTEMSEntry(**values))

def _extract_ssh_proxy(tree, config):
    for source in iter_section_configs(tree, "firewall ssh setting"):
        values = source_model_kwargs(
            evaluate_config("firewall ssh setting", source.config), model_type=FGSSHSetting,
            source_scope=source.source_scope, source_parents=source.parent_objects,
        )
        config.certificates.ssh_settings.append(FGSSHSetting(vdom=source.vdom, **values))
    for path, destination in (
        ("firewall ssh local-ca", config.certificates.ssh_local_cas),
        ("firewall ssh local-key", config.certificates.ssh_local_keys),
    ):
        for source in iter_section_edits(tree, path):
            values = source_model_kwargs(
                evaluate_edit(path, source.edit), model_type=FGSSHLocalCredential,
                name=source.edit.name,
                secret_flags={"private-key": "private_key_configured", "password": "password_configured"},
                source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
            values["public_key_configured"] = _secret_present(source.edit, "public-key")
            values["raw_extra"].pop("public-key", None)
            destination.append(FGSSHLocalCredential(**values))

def _extract_urlfilter_tables(tree, config):
    path = "webfilter urlfilter"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGURLFilterTable, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        _assign_numeric_id(values, source.edit.name)
        entries_cfg = get_child_config(source.edit, "entries")
        if entries_cfg is not None:
            values["entries"] = []
            for edit in entries_cfg.edits:
                child_eval = evaluate_edit(f"{path} entries", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGURLFilterEntry)
                _assign_numeric_id(child_values, edit.name)
                values["entries"].append(FGURLFilterEntry(**child_values))
        config.security.url_filter_tables.append(FGURLFilterTable(**values))

def _extract_dns_domain_filter_tables(tree, config):
    path = "dnsfilter domain-filter"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGDNSDomainFilterTable, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        _assign_numeric_id(values, source.edit.name)
        entries_cfg = get_child_config(source.edit, "entries")
        if entries_cfg is not None:
            values["entries"] = []
            for edit in entries_cfg.edits:
                child_eval = evaluate_edit(f"{path} entries", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGDNSDomainFilterEntry)
                _assign_numeric_id(child_values, edit.name)
                values["entries"].append(FGDNSDomainFilterEntry(**child_values))
        config.security.dns_domain_filter_tables.append(FGDNSDomainFilterTable(**values))

def _extract_dnsfilter_profiles(tree, config):
    path = "dnsfilter profile"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGDNSFilterProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        dom_child = get_child_config(source.edit, "domain-filter")
        if dom_child is not None:
            dom_eval = evaluate_config(f"{path} domain-filter", dom_child)
            values["domain_filter"] = FGDNSDomainSettings(**source_model_kwargs(dom_eval, model_type=FGDNSDomainSettings))
            if "domain-filter-table" in dom_eval.values:
                values["domain_filter_table"] = dom_eval.values["domain-filter-table"]
                values["explicit_fields"].add("domain_filter_table")
        ftgd_child = get_child_config(source.edit, "ftgd-dns")
        if ftgd_child is not None:
            ftgd_eval = evaluate_config(f"{path} ftgd-dns", ftgd_child)
            # A filters-only container has no settings record of its own.
            if ftgd_child.commands:
                values["ftgd_dns"] = FGDNSFortiGuardSettings(**source_model_kwargs(
                    ftgd_eval, model_type=FGDNSFortiGuardSettings,
                ))
            if "options" in ftgd_eval.values:
                values["ftgd_options"] = ftgd_eval.values["options"]
                values["explicit_fields"].add("ftgd_options")
            filters_child = get_child_config(ftgd_child, "filters")
            if filters_child is not None:
                values["ftgd_filters"] = []
                for edit in filters_child.edits:
                    child_eval = evaluate_edit(f"{path} ftgd-dns filters", edit)
                    child_values = source_model_kwargs(child_eval, model_type=FGDNSFilterFTGDFilter)
                    _assign_numeric_id(child_values, edit.name)
                    values["ftgd_filters"].append(FGDNSFilterFTGDFilter(**child_values))
        config.security.dns_filter_profiles.append(FGDNSFilterProfile(**values))

def _extract_application_lists(tree, config):
    path = "application list"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGApplicationList, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        entries_cfg = get_child_config(source.edit, "entries")
        if entries_cfg is not None:
            values["entries"] = []
            for edit in entries_cfg.edits:
                child_eval = evaluate_edit(f"{path} entries", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGApplicationListEntry)
                _assign_numeric_id(child_values, edit.name)
                values["entries"].append(FGApplicationListEntry(**child_values))
        config.security.application_lists.append(FGApplicationList(**values))

def _extract_file_filter_profiles(tree, config):
    path = "file-filter profile"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGFileFilterProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        rules_cfg = get_child_config(source.edit, "rules")
        if rules_cfg is not None:
            values["rules"] = []
            for edit in rules_cfg.edits:
                child_eval = evaluate_edit(f"{path} rules", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGFileFilterRule, name=edit.name)
                values["rules"].append(FGFileFilterRule(**child_values))
        config.security.file_filter_profiles.append(FGFileFilterProfile(**values))

def _extract_voip_profiles(tree, config):
    path = "voip profile"
    combined_edits = []
    for source, edits in iter_grouped_section_edits(tree, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(evaluation, model_type=FGVoIPProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        combined = combine_source_edits(edits)
        combined_edits.append(combined)
        sip_child = get_child_config(combined, "sip")
        if sip_child is not None:
            sip_eval = evaluate_config(f"{path} sip", sip_child)
            values["sip"] = FGSIPSettings(
                values=sanitize_source_attributes(sip_eval.values, preserve_keys=True),
                raw_extra=sanitize_source_attributes(sip_eval.untyped_values, preserve_keys=True),
                explicit_fields=set(sip_eval.explicit_fields), unset_fields=set(sip_eval.unset_fields),
            )
            for key, target in (
                ("status", "sip_status"),
                ("rtp", "sip_rtp"),
                ("strict-register", "sip_strict_register"),
                ("invite-rate", "sip_invite_rate"),
                ("register-rate", "sip_register_rate"),
                ("log-violations", "sip_log_violations"),
            ):
                if key in sip_eval.values:
                    values[target] = sip_eval.values[key]
                    values["explicit_fields"].add(target)
        config.security.voip_profiles.append(FGVoIPProfile(**values))

def _extract_waf_profiles(tree, config):
    path = "waf profile"
    combined_configs = []
    for source, edits in iter_grouped_section_edits(tree, path):
        values = source_model_kwargs(evaluate_edit_sequence(path, edits), model_type=FGWAFProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        children = []
        blocks = {}
        def walk(node, parent_path):
            child_path = f"{parent_path} {node.name}"
            if node.commands:
                blocks.setdefault(child_path, []).append(node)
            for child in node.children:
                walk(child, child_path)
        for edit in edits:
            for child in edit.children:
                walk(child, path)
        for child_path, nodes in blocks.items():
            combined = ConfigNode(name=child_path, commands=[command for node in nodes for command in node.commands])
            combined_configs.append(combined)
            result = evaluate_config(child_path, combined)
            children.append(FGWAFChild(source_path=child_path,
                values=sanitize_source_attributes(result.values, preserve_keys=True),
                raw_extra=sanitize_source_attributes(result.untyped_values, preserve_keys=True),
                explicit_fields=set(result.explicit_fields), unset_fields=set(result.unset_fields)))
        values["children"] = children
        config.security.waf_profiles.append(FGWAFProfile(**values))

def _extract_ssl_ssh_profiles(tree, config):
    path = "firewall ssl-ssh-profile"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGSSLSSHProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        protocols = []
        for proto in ("ssl", "https", "ftps", "imaps", "pop3s", "smtps", "ssh", "dot"):
            child = get_child_config(source.edit, proto)
            if child is not None:
                child_eval = evaluate_config(f"{path} {proto}", child)
                child_values = source_model_kwargs(child_eval, model_type=FGSSLSSHProtocolConfig)
                child_values["protocol"] = proto
                protocols.append(FGSSLSSHProtocolConfig(**child_values))
        values["protocols"] = protocols
        exemptions_cfg = get_child_config(source.edit, "ssl-exempt")
        if exemptions_cfg is not None:
            values["exemptions"] = []
            for edit in exemptions_cfg.edits:
                child_eval = evaluate_edit(f"{path} ssl-exempt", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGSSLSSHExemption)
                _assign_numeric_id(child_values, edit.name)
                values["exemptions"].append(FGSSLSSHExemption(**child_values))
        config.security.ssl_ssh_profiles.append(FGSSLSSHProfile(**values))

def _extract_log_threat_weight(tree, config):
    path = "log threat-weight"
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGLogThreatWeight, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        for child_name, model_cls in (
            ("level", FGThreatWeightLevel),
            ("ips", FGThreatWeightIPS),
            ("malware", FGThreatWeightMalware),
        ):
            child_cfg = get_child_config(source.config, child_name)
            if child_cfg is not None:
                child_eval = evaluate_config(f"{path} {child_name}", child_cfg)
                values[child_name] = model_cls(**source_model_kwargs(child_eval, model_type=model_cls))
        for cat_name in ("web", "application"):
            cat_cfg = get_child_config(source.config, cat_name)
            if cat_cfg is not None:
                entries = []
                for edit in cat_cfg.edits:
                    edit_eval = evaluate_edit(f"{path} {cat_name}", edit)
                    edit_vals = source_model_kwargs(edit_eval, model_type=FGThreatWeightCategoryEntry)
                    _assign_numeric_id(edit_vals, edit.name)
                    entries.append(FGThreatWeightCategoryEntry(**edit_vals))
                values[cat_name] = entries
        config.logging.log_threat_weights.append(FGLogThreatWeight(**values))

def _extract_local_in_policies(tree, config, path: str, address_family: str):
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGLocalInPolicy, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["address_family"] = address_family
        _assign_numeric_id(values, source.edit.name, "policy_id")
        config.firewall.local_in_policies.append(FGLocalInPolicy(**values))
