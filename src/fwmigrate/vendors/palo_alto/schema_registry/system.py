"""PAN-OS schema registry definitions (system)."""

from __future__ import annotations

from .shared import _spec

_spec("admin_role", ("admin-role", "entry"), scalar=("role-scope",), nested=("permissions",), field_map={"role-scope": "role_scope"})

_spec("local_user", ("local-user", "entry"), scalar=("disabled", "password"))

_spec("local_user_database", ("local-user-database", "user", "entry"), scalar=("disabled", "phash", "password"), field_map={"phash": "password_configured"})

_spec("local_user_group", ("local-user-database", "user-group", "entry"), members=("user",), field_map={"user": "members"})

_spec("local_user_group_compat", ("local-user-group", "entry"), members=("members",))

_spec("certificate", ("certificate", "entry"), scalar=("common-name", "algorithm", "ca", "expiry-epoch", "not-valid-before", "not-valid-after", "subject", "issuer", "public-key", "private-key"), field_map={"common-name": "common_name", "expiry-epoch": "expiry_epoch", "not-valid-before": "not_valid_before", "not-valid-after": "not_valid_after", "public-key": "public_key", "private-key": "private_key_configured"})

_spec("password_complexity", ("mgt-config", "password-complexity"), scalar=("enabled", "minimum-length", "minimum-uppercase-letters", "minimum-lowercase-letters", "minimum-numeric-letters", "minimum-special-characters", "block-username-inclusion", "new-password-differs-by-characters", "password-history-count"), field_map={"minimum-length": "minimum_length", "minimum-uppercase-letters": "minimum_uppercase_letters", "minimum-lowercase-letters": "minimum_lowercase_letters", "minimum-numeric-letters": "minimum_numeric_letters", "minimum-special-characters": "minimum_special_characters", "block-username-inclusion": "block_username_inclusion", "new-password-differs-by-characters": "new_password_differs_by_characters", "password-history-count": "password_history_count"})

_spec("user_id_agent", ("user-id-agent", "entry"), scalar=("host", "port", "disabled", "ntlm-auth", "ldap-proxy"), field_map={"ntlm-auth": "ntlm_auth", "ldap-proxy": "ldap_proxy"})

_spec("user_identification", ("vsys", "entry", "user-identification"))

_spec("user_id_collector", ("vsys", "entry", "user-id-collector"))

_spec("log_system_setting", ("log-settings", "system"), nested=("match-list",), field_map={"match-list": "match_list"})

_spec("log_config_setting", ("log-settings", "config"), nested=("match-list",), field_map={"match-list": "match_list"})

_spec("log_threat_setting", ("log-settings", "threat"), nested=("match-list",), field_map={"match-list": "match_list"})

_spec("log_traffic_setting", ("log-settings", "traffic"), nested=("match-list",), field_map={"match-list": "match_list"})

_spec("log_wildfire_setting", ("log-settings", "wildfire"), nested=("match-list",), field_map={"match-list": "match_list"})

_spec("log_userid_setting", ("log-settings", "userid"), nested=("match-list",), field_map={"match-list": "match_list"})
