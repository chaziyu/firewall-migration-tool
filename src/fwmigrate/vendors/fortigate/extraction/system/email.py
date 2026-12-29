from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_config,
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
    _secret_present,
)
from fwmigrate.vendors.fortigate.model.system.email import (
    FGEmailAlertSettings,
    FGEmailServer,
)


def _extract_email_settings(tree, config):
    _extract_config_settings(
        tree, config, "alertemail setting", "email_alert_settings", FGEmailAlertSettings,
        field_map={"IPS-logs": "ips_logs", "HA-logs": "ha_logs", "IPsec-errors-logs": "ipsec_errors_logs", "FDS-update-logs": "fds_update_logs", "PPP-errors-logs": "ppp_errors_logs", "FDS-license-expiring-warning": "fds_license_expiring_warning", "FIPS-CC-errors": "fips_cc_errors", "FSSO-disconnect-logs": "fsso_disconnect_logs", "FDS-license-expiring-days": "fds_license_expiring_days"},
        skip_empty=True,
    )
    path = "system email-server"
    for source in iter_section_configs(tree, path):
        if not source.config.commands:
            continue
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGEmailServer, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        # Only report the presence of SMTP credentials, never the credential.
        if "password" in evaluation.explicit_fields or "password" in evaluation.unset_fields:
            values["password_configured"] = _secret_present(source.config, "password")
        for key in ("password", "unparsed_password", "unsupported_append_password"):
            values["raw_extra"].pop(key, None)
        config.system.email_servers.append(FGEmailServer(**values))
