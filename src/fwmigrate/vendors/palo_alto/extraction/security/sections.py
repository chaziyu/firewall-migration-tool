"""PAN-OS security domain section specifications."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.security.hip import PANHIPObject, PANHIPProfile
from fwmigrate.vendors.palo_alto.model.security.profiles import (
    PANAntiSpywareProfile,
    PANAntivirusProfile,
    PANDataFilteringProfile,
    PANDecryptionProfile,
    PANDoSProtectionProfile,
    PANFileBlockingProfile,
    PANSSLDecryptSetting,
    PANSecurityProfileGroup,
    PANURLFilteringProfile,
    PANVulnerabilityProfile,
    PANWildFireProfile,
)

from ..common import common_source_kwargs, extract_named, extract_structured, source_fields, value, values
from ..context import PANWalkContext
from ..registry import PANSectionSpec, section_spec
from .anti_spyware import extract_anti_spyware
from .vulnerability import extract_vulnerability


def extract_security_profile_group(
    element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANSecurityProfileGroup:
    extra, explicit = source_fields(element, spec)
    return PANSecurityProfileGroup(
        **common_source_kwargs(element, path, context, source_order),
        antivirus=values(element, "virus"),
        anti_spyware=values(element, "spyware"),
        vulnerability=values(element, "vulnerability"),
        url_filtering=values(element, "url-filtering"),
        file_blocking=values(element, "file-blocking"),
        wildfire_analysis=values(element, "wildfire-analysis"),
        data_filtering=values(element, "data-filtering"),
        gtp=values(element, "gtp"),
        sctp=values(element, "sctp"),
        ai_security=values(element, "ai-security"),
        disable_override=value(element, "disable-override"),
        raw_extra=extra,
        explicit_fields=explicit,
    )


SECTIONS = (
    section_spec(
        "security_profile_group",
        (("profile-group", "entry"),),
        "security.security_profile_groups",
        model_type=PANSecurityProfileGroup,
        members=("virus", "spyware", "vulnerability", "url-filtering", "file-blocking", "wildfire-analysis", "data-filtering", "gtp", "sctp", "ai-security"),
        scalar=("disable-override",),
        field_map={
            "virus": "antivirus", "spyware": "anti_spyware", "url-filtering": "url_filtering",
            "file-blocking": "file_blocking", "wildfire-analysis": "wildfire_analysis",
            "data-filtering": "data_filtering", "disable-override": "disable_override",
        },
        extractor=extract_security_profile_group,
    ),
    section_spec(
        "vulnerability_profile",
        (("profiles", "vulnerability", "entry"),),
        "security.vulnerability_profiles",
        model_type=PANVulnerabilityProfile,
        nested=("rules", "exceptions", "threat-exception"),
        field_map={"threat-exception": "exceptions"},
        extractor=extract_vulnerability,
    ),
    section_spec(
        "antivirus_profile",
        (("profiles", "virus", "entry"),),
        "security.antivirus_profiles",
        model_type=PANAntivirusProfile,
        scalar=("description", "packet-capture", "wfrt-hold-mode"),
        nested=("decoder", "application", "threat-exception"),
        field_map={
            "packet-capture": "packet_capture", "wfrt-hold-mode": "wildfire_hold_mode",
            "decoder": "decoders", "application": "applications", "threat-exception": "threat_exceptions",
        },
        extractor=extract_structured(
            PANAntivirusProfile,
            entry_list_fields={
                "decoder": "decoders",
                "application": "applications",
                "threat-exception": "threat_exceptions",
                "mlav-engine-filebased-enabled": "inline_file_models",
            },
        ),
    ),
    section_spec(
        "anti_spyware_profile",
        (("profiles", "spyware", "entry"),),
        "security.anti_spyware_profiles",
        model_type=PANAntiSpywareProfile,
        scalar=("description", "cloud-inline-analysis"),
        nested=("botnet-domains", "rules", "threat-exception"),
        field_map={
            "cloud-inline-analysis": "cloud_inline_analysis",
            "botnet-domains": "botnet_domains",
            "threat-exception": "threat_exceptions",
        },
        extractor=extract_anti_spyware,
    ),
    section_spec(
        "url_filtering_profile",
        (("profiles", "url-filtering", "entry"),),
        "security.url_filtering_profiles",
        model_type=PANURLFilteringProfile,
        scalar=("description", "log-http-hdr-xff", "log-http-hdr-user-agent", "log-http-hdr-referer", "safe-search-enforcement", "local-inline-cat", "cloud-inline-cat"),
        members=("allow", "alert", "block", "continue", "override"),
        nested=("credential-enforcement",),
        field_map={
            "continue": "continue_categories", "override": "override_categories",
            "credential-enforcement": "credential_enforcement",
            "log-http-hdr-xff": "log_http_hdr_xff",
            "log-http-hdr-user-agent": "log_http_hdr_user_agent",
            "log-http-hdr-referer": "log_http_hdr_referer",
            "safe-search-enforcement": "safe_search_enforcement",
        },
        extractor=extract_structured(PANURLFilteringProfile, dict_fields={"credential-enforcement": "credential_enforcement"}),
    ),
    section_spec(
        "file_blocking_profile",
        (("profiles", "file-blocking", "entry"),),
        "security.file_blocking_profiles",
        model_type=PANFileBlockingProfile,
        scalar=("description",),
        nested=("rules",),
        extractor=extract_structured(PANFileBlockingProfile, entry_list_fields={"rules": "rules"}),
    ),
    section_spec(
        "wildfire_profile",
        (("profiles", "wildfire-analysis", "entry"),),
        "security.wildfire_profiles",
        model_type=PANWildFireProfile,
        scalar=("description",),
        nested=("rules",),
        extractor=extract_structured(PANWildFireProfile, entry_list_fields={"rules": "rules"}),
    ),
    section_spec(
        "data_filtering_profile",
        (("profiles", "data-filtering", "entry"),),
        "security.data_filtering_profiles",
        model_type=PANDataFilteringProfile,
        scalar=("description", "data-capture"),
        nested=("rules",),
        field_map={"data-capture": "data_capture"},
        extractor=extract_structured(PANDataFilteringProfile, entry_list_fields={"rules": "rules"}),
    ),
    section_spec(
        "dos_protection_profile",
        (("profiles", "dos-protection", "entry"),),
        "security.dos_protection_profiles",
        model_type=PANDoSProtectionProfile,
        scalar=("description", "type"),
        nested=("flood", "resource"),
        extractor=extract_structured(PANDoSProtectionProfile, dict_fields={"flood": "flood", "resource": "resource"}),
    ),
    section_spec(
        "decryption_profile",
        (("profiles", "decryption", "entry"),),
        "security.decryption_profiles",
        model_type=PANDecryptionProfile,
        nested=("ssl-forward-proxy", "ssl-inbound-proxy", "ssl-no-proxy", "ssl-protocol-settings", "ssh-proxy"),
        field_map={
            "ssl-forward-proxy": "ssl_forward_proxy", "ssl-inbound-proxy": "ssl_inbound_proxy",
            "ssl-no-proxy": "ssl_no_proxy", "ssl-protocol-settings": "ssl_protocol_settings",
            "ssh-proxy": "ssh_proxy",
        },
        extractor=extract_structured(
            PANDecryptionProfile,
            dict_fields={
                "ssl-forward-proxy": "ssl_forward_proxy",
                "ssl-inbound-proxy": "ssl_inbound_proxy",
                "ssl-no-proxy": "ssl_no_proxy",
                "ssl-protocol-settings": "ssl_protocol_settings",
                "ssh-proxy": "ssh_proxy",
            },
        ),
    ),
    section_spec(
        "hip_object",
        (("hip-objects", "entry"),),
        "security.hip_objects",
        model_type=PANHIPObject,
        scalar=("description",),
        nested=("host-info", "network-info", "patch-management", "disk-backup", "disk-encryption", "mobile-device", "certificate"),
        field_map={
            "host-info": "host_info", "network-info": "network_info",
            "patch-management": "patch_management", "disk-backup": "disk_backup",
            "disk-encryption": "disk_encryption", "mobile-device": "mobile_device",
        },
        extractor=extract_structured(
            PANHIPObject,
            dict_fields={
                "host-info": "host_info", "network-info": "network_info",
                "patch-management": "patch_management", "disk-backup": "disk_backup",
                "disk-encryption": "disk_encryption", "mobile-device": "mobile_device",
                "certificate": "certificate",
            },
        ),
    ),
    section_spec(
        "hip_profile",
        (("hip-profiles", "entry"),),
        "security.hip_profiles",
        model_type=PANHIPProfile,
        scalar=("match", "description"),
        extractor=extract_named(PANHIPProfile),
    ),
    section_spec(
        "ssl_decrypt",
        (("shared", "ssl-decrypt"),),
        "security.ssl_decrypt_settings",
        model_type=PANSSLDecryptSetting,
        nested=("forward-trust-certificate", "forward-untrust-certificate", "ssl-exclude-cert"),
        members=("trusted-root-CA",),
        field_map={
            "forward-trust-certificate": "forward_trust_certificate",
            "forward-untrust-certificate": "forward_untrust_certificate",
            "trusted-root-CA": "trusted_root_ca",
            "ssl-exclude-cert": "ssl_exclude_cert",
        },
        extractor=extract_structured(
            PANSSLDecryptSetting,
            default_name="ssl-decrypt",
            dict_fields={
                "forward-trust-certificate": "forward_trust_certificate",
                "forward-untrust-certificate": "forward_untrust_certificate",
            },
            entry_list_fields={"ssl-exclude-cert": "ssl_exclude_cert"},
        ),
    ),
)
