from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    secret_present,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.wireless.config import FGWirelessConfig
from fwmigrate.vendors.fortigate.model.wireless.controller import (
    FGWirelessVAP,
    FGWirelessWTP,
)
from fwmigrate.vendors.fortigate.model.wireless.profiles import (
    FGWirelessWTPProfile,
    FGWirelessWTPProfilePlatform,
)


def extract_wireless_vaps(index: SectionIndex, config: FGWirelessConfig) -> None:
    path = "wireless-controller vap"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGWirelessVAP, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["passphrase_configured"] = secret_present(source.edit, "passphrase") or secret_present(source.edit, "key")
        values["raw_extra"].pop("passphrase", None)
        values["raw_extra"].pop("key", None)
        config.wireless_vaps.append(FGWirelessVAP(**values))


def extract_wireless_wtps(index: SectionIndex, config: FGWirelessConfig) -> None:
    path = "wireless-controller wtp"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGWirelessWTP, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["wtp_id"] = source.edit.name
        values["login_passwd_configured"] = secret_present(source.edit, "login-passwd")
        values["raw_extra"].pop("login-passwd", None)
        config.wireless_wtps.append(FGWirelessWTP(**values))


def extract_wtp_profiles(index: SectionIndex, config: FGWirelessConfig) -> None:
    path = "wireless-controller wtp-profile"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGWirelessWTPProfile, name=source.edit.name, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["login_passwd_configured"] = secret_present(source.edit, "login-passwd")
        values["raw_extra"].pop("login-passwd", None)
        platform_cfg = get_child_config(source.edit, "platform")
        if platform_cfg is not None:
            platform_eval = evaluate_config(f"{path} platform", platform_cfg)
            platform_values = source_model_kwargs(platform_eval, model_type=FGWirelessWTPProfilePlatform)
            values["platform_config"] = FGWirelessWTPProfilePlatform(**platform_values)
            if values.get("platform") is None and platform_values.get("type") is not None:
                values["platform"] = platform_values["type"]
        config.wtp_profiles.append(FGWirelessWTPProfile(**values))
