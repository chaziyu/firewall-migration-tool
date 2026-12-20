"""PAN-OS schema registry definitions (policies)."""

from __future__ import annotations

from .shared import _spec

_spec("security_profile_group", ("profile-group", "entry"), members=("virus", "spyware", "vulnerability", "url-filtering", "file-blocking", "wildfire-analysis", "data-filtering", "gtp", "sctp", "ai-security"), scalar=("disable-override",), field_map={"virus": "antivirus", "spyware": "anti_spyware", "url-filtering": "url_filtering", "file-blocking": "file_blocking", "wildfire-analysis": "wildfire_analysis", "data-filtering": "data_filtering", "disable-override": "disable_override"})

_spec("vulnerability_profile", ("profiles", "vulnerability", "entry"), nested=("rules", "exceptions", "threat-exception"), field_map={"threat-exception": "exceptions"})

_spec("administrator", ("administrators", "entry"), scalar=("role-type", "built-in-role", "custom-admin-role", "authentication-profile", "password"), field_map={"role-type": "role_type", "built-in-role": "built_in_role", "custom-admin-role": "custom_admin_role", "authentication-profile": "authentication_profile"})

_spec("administrator_mgt_config", ("mgt-config", "users", "entry"), scalar=("role-type", "built-in-role", "custom-admin-role", "authentication-profile", "password"), nested=("permissions",), field_map={"role-type": "role_type", "built-in-role": "built_in_role", "custom-admin-role": "custom_admin_role", "authentication-profile": "authentication_profile"})

_spec("group_mapping", ("group-mapping", "entry"), scalar=("server-profile", "disabled", "use-ldap-for-serialno-check", "ldap-serial-number-check", "use-modify-timestamp", "limited-group-search", "nested-group-level", "alternate-user-name-1", "alternate-user-name-2", "alternate-user-name-3", "last-modify-attr", "last-modify-attribute"), members=("group-object", "group-member", "group-name", "user-object", "user-name", "user-email", "group-email", "container-object", "group-include-list", "group-object-attributes", "group-member-attributes", "group-name-attributes", "user-object-attributes", "user-name-attributes", "user-email-attributes", "group-email-attributes", "container-object-attributes", "alternate-username-1", "alternate-username-2", "alternate-username-3"), field_map={"server-profile": "server_profile", "use-ldap-for-serialno-check": "ldap_serial_number_check", "use-modify-timestamp": "use_modify_timestamp", "limited-group-search": "limited_group_search", "nested-group-level": "nested_group_level", "alternate-user-name-1": "alternate_username_1", "alternate-user-name-2": "alternate_username_2", "alternate-user-name-3": "alternate_username_3", "last-modify-attr": "last_modify_attribute", "group-object": "group_object_attributes", "group-member": "group_member_attributes", "group-name": "group_name_attributes", "user-object": "user_object_attributes", "user-name": "user_name_attributes", "user-email": "user_email_attributes", "group-email": "group_email_attributes", "container-object": "container_object_attributes", "group-include-list": "group_include_list"})

_spec("anti_spyware_profile", ("profiles", "spyware", "entry"), scalar=("description", "cloud-inline-analysis"), nested=("botnet-domains", "rules", "threat-exception"), field_map={"cloud-inline-analysis": "cloud_inline_analysis", "botnet-domains": "botnet_domains", "threat-exception": "threat_exceptions"})

_spec("url_filtering_profile", ("profiles", "url-filtering", "entry"), scalar=("description", "log-http-hdr-xff", "log-http-hdr-user-agent", "log-http-hdr-referer", "safe-search-enforcement", "local-inline-cat", "cloud-inline-cat"), members=("allow", "alert", "block", "continue", "override"), nested=("credential-enforcement",), field_map={"continue": "continue_categories", "override": "override_categories", "credential-enforcement": "credential_enforcement", "log-http-hdr-xff": "log_http_hdr_xff", "log-http-hdr-user-agent": "log_http_hdr_user_agent", "log-http-hdr-referer": "log_http_hdr_referer", "safe-search-enforcement": "safe_search_enforcement"})

_spec("file_blocking_profile", ("profiles", "file-blocking", "entry"), scalar=("description",), nested=("rules",))

_spec("wildfire_profile", ("profiles", "wildfire-analysis", "entry"), scalar=("description",), nested=("rules",))

_spec("data_filtering_profile", ("profiles", "data-filtering", "entry"), scalar=("description", "data-capture"), nested=("rules",), field_map={"data-capture": "data_capture"})

_spec("dos_protection_profile", ("profiles", "dos-protection", "entry"), scalar=("description", "type"), nested=("flood", "resource"))

_spec("decryption_profile", ("profiles", "decryption", "entry"), nested=("ssl-forward-proxy", "ssl-inbound-proxy", "ssl-no-proxy", "ssl-protocol-settings", "ssh-proxy"), field_map={"ssl-forward-proxy": "ssl_forward_proxy", "ssl-inbound-proxy": "ssl_inbound_proxy", "ssl-no-proxy": "ssl_no_proxy", "ssl-protocol-settings": "ssl_protocol_settings", "ssh-proxy": "ssh_proxy"})

_spec("log_forwarding_profile", ("log-settings", "profiles", "entry"), scalar=("description", "enhanced-application-logging"), nested=("match-list",), field_map={"enhanced-application-logging": "enhanced_application_logging", "match-list": "match_list"})

_spec("authentication_profile", ("authentication-profile", "entry"), members=("allow-list",), scalar=("username-modifier", "user-domain"), nested=("method", "single-sign-on", "lockout", "multi-factor-auth"), field_map={"allow-list": "allow_list", "username-modifier": "username_modifier", "user-domain": "user_domain", "single-sign-on": "single_sign_on", "multi-factor-auth": "multi_factor_auth"})

_spec("authentication_sequence", ("authentication-sequence", "entry"), members=("authentication-profiles",), scalar=("use-domain-find-profile",), field_map={"authentication-profiles": "authentication_profiles", "use-domain-find-profile": "use_domain_find_profile"})

_spec("qos_profile", ("network", "qos", "profile", "entry"), nested=("class-bandwidth-type",), field_map={"class-bandwidth-type": "class_bandwidth_type"})

_spec("zone_protection_profile", ("network", "profiles", "zone-protection-profile", "entry"), scalar=("description", "discard-ip-spoof", "discard-strict-source-routing", "discard-loose-source-routing", "tcp-reject-non-syn", "asymmetric-path", "discard-ip-frag", "strict-ip-check"), nested=("flood", "scan"), field_map={"discard-ip-spoof": "discard_ip_spoof", "discard-strict-source-routing": "discard_strict_source_routing", "discard-loose-source-routing": "discard_loose_source_routing", "tcp-reject-non-syn": "tcp_reject_non_syn", "asymmetric-path": "asymmetric_path", "discard-ip-frag": "discard_ip_frag", "strict-ip-check": "strict_ip_check"})

_spec("radius_server_profile", ("server-profile", "radius", "entry"), scalar=("timeout", "retries"), nested=("protocol", "server"), field_map={"server": "servers"})

_spec("ldap_server_profile", ("server-profile", "ldap", "entry"), scalar=("ldap-type", "ssl", "verify-server-certificate", "base", "bind-dn", "bind-password", "bind-timelimit", "timelimit"), nested=("server",), field_map={"ldap-type": "ldap_type", "verify-server-certificate": "verify_server_certificate", "bind-dn": "bind_dn", "bind-password": "bind_password_configured", "bind-timelimit": "bind_timelimit", "server": "servers"})

_spec("tacplus_server_profile", ("server-profile", "tacplus", "entry"), scalar=("protocol", "timeout", "use-single-connection"), nested=("server",), field_map={"server": "servers", "use-single-connection": "use_single_connection"})

_spec("kerberos_server_profile", ("server-profile", "kerberos", "entry"), nested=("server",), field_map={"server": "servers"})

_spec("saml_idp_server_profile", ("server-profile", "saml-idp", "entry"), scalar=("entity-id", "sso-url", "slo-url", "sso-binding", "slo-binding", "certificate", "max-clock-skew"), field_map={"entity-id": "entity_id", "sso-url": "sso_url", "slo-url": "slo_url", "sso-binding": "sso_binding", "slo-binding": "slo_binding", "max-clock-skew": "max_clock_skew"})

_spec("mfa_server_profile", ("server-profile", "mfa", "entry"), scalar=("mfa-vendor-type",), nested=("mfa-config",), field_map={"mfa-vendor-type": "mfa_vendor_type", "mfa-config": "mfa_config"})

_spec("ssl_tls_service_profile", ("ssl-tls-service-profile", "entry"), scalar=("certificate",), nested=("protocol-settings",), field_map={"protocol-settings": "protocol_settings"})

_spec("syslog_server_profile", ("log-settings", "syslog", "entry"), nested=("server",), field_map={"server": "servers"})

_spec("email_server_profile", ("log-settings", "email", "entry"), nested=("server",), field_map={"server": "servers"})

_spec("snmptrap_server_profile", ("log-settings", "snmptrap", "entry"), nested=("version",))

_spec("http_server_profile", ("log-settings", "http", "entry"), scalar=("tag-registration",), nested=("server",), field_map={"tag-registration": "tag_registration", "server": "servers"})

_spec("syslog_server_profile_compat", ("server-profile", "syslog", "entry"), nested=("server",), field_map={"server": "servers"})

_spec("email_server_profile_compat", ("server-profile", "email", "entry"), nested=("server",), field_map={"server": "servers"})

_spec("snmptrap_server_profile_compat", ("server-profile", "snmptrap", "entry"), nested=("version",))

_spec("http_server_profile_compat", ("server-profile", "http", "entry"), scalar=("tag-registration",), nested=("server",), field_map={"tag-registration": "tag_registration", "server": "servers"})

_spec("netflow_server_profile", ("server-profile", "netflow", "entry"), scalar=("active-timeout", "export-pan-fields", "export-enterprise-fields"), nested=("template-refresh-rate", "server"), field_map={"active-timeout": "active_timeout", "export-pan-fields": "export_pan_fields", "export-enterprise-fields": "export_enterprise_fields", "template-refresh-rate": "template_refresh_rate", "server": "servers"})

_spec("password_profile", ("mgt-config", "password-profile", "entry"), scalar=("expiration-period", "expiration-warning-period", "post-expiration-grace-period", "post-expiration-admin-login-count"), field_map={"expiration-period": "expiration_period", "expiration-warning-period": "expiration_warning_period", "post-expiration-grace-period": "post_expiration_grace_period", "post-expiration-admin-login-count": "post_expiration_admin_login_count"})

_spec("scp_server_profile", ("server-profile", "scp", "entry"), scalar=("hostname", "port", "username", "password", "protocol"), nested=("server",), field_map={"password": "password_configured", "server": "servers"})

_spec("ssh_server_profile", ("server-profile", "ssh", "entry"), scalar=("hostname", "port", "username", "password", "protocol"), nested=("server",), field_map={"password": "password_configured", "server": "servers"})

_spec("ssl_decrypt", ("shared", "ssl-decrypt"), nested=("forward-trust-certificate", "forward-untrust-certificate", "ssl-exclude-cert"), members=("trusted-root-CA",), field_map={"forward-trust-certificate": "forward_trust_certificate", "forward-untrust-certificate": "forward_untrust_certificate", "trusted-root-CA": "trusted_root_ca", "ssl-exclude-cert": "ssl_exclude_cert"})

_spec("certificate_profile", ("certificate-profile", "entry"), scalar=("domain", "use-crl", "use-ocsp", "crl-receive-timeout", "ocsp-receive-timeout", "cert-status-timeout"), nested=("username-field", "CA"), field_map={"username-field": "username_field", "use-crl": "use_crl", "use-ocsp": "use_ocsp", "crl-receive-timeout": "crl_receive_timeout", "ocsp-receive-timeout": "ocsp_receive_timeout", "cert-status-timeout": "cert_status_timeout", "CA": "ca_certificates"})
