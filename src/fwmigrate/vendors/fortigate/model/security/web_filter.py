from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGWebFilterWebSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    allowlist: list[str] = Field(default_factory=list)
    blocklist: str | None = None
    bword_table: int | None = None
    bword_threshold: int | None = None
    content_header_list: int | None = None
    keyword_match: list[str] = Field(default_factory=list)
    log_search: str | None = None
    safe_search: list[str] = Field(default_factory=list)
    urlfilter_table: int | None = None
    vimeo_restrict: str | None = None
    youtube_restrict: str | None = None


class FGWebFilterSearchEngine(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    charset: str | None = None
    hostname: str | None = None
    query: str | None = None
    safesearch: str | None = None
    safesearch_str: str | None = None
    url: str | None = None


class FGWebFilterFTGDFilter(FGScopedSourceModel):
    id: int | None = None
    category: int | None = None
    action: str | None = None
    log: str | None = None
    warning_prompt: str | None = None
    warn_duration: str | None = None
    auth_usr_grp: list[str] = Field(default_factory=list)
    override_replacemsg: str | None = None


class FGWebFilterFTGDSettings(FGScopedSourceModel):
    options: list[str] = Field(default_factory=list)
    overrides: list[str] = Field(default_factory=list)
    exempt_quota: str | None = None
    max_quota_timeout: int | None = None
    rate_crl_urls: int | None = None
    rate_css_urls: int | None = None
    rate_image_urls: int | None = None
    rate_javascript_urls: int | None = None


class FGWebFilterOverrideSettings(FGScopedSourceModel):
    ovrd_scope: str | None = None


class FGURLFilterEntry(FGScopedSourceModel):
    id: int | None = None
    url: str | None = None
    type: str | None = None
    action: str | None = None
    status: str | None = None
    exempt: str | None = None
    web_proxy_profile: str | None = None
    referrer_host: str | None = None
    dns_address_family: str | None = None
    antiphish_action: str | None = None


class FGWebFilterLocalCategory(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    id: int | None = None
    status: str | None = None
    desc: str | None = None


class FGWebFilterLocalRating(FGScopedSourceModel):
    url: str
    vdom: str | None = "root"
    rating: list[int] = Field(default_factory=list)
    status: str | None = None
    comment: str | None = None


class FGWebFilterOverride(FGScopedSourceModel):
    id: int | None = None
    vdom: str | None = "root"
    status: str | None = None
    user: str | None = None
    user_group: str | None = None
    ip: str | None = None
    ip6: str | None = None
    new_profile: str | None = None
    old_profile: str | None = None
    scope: str | None = None
    expires: str | None = None
    initiator: str | None = None


class FGWebFilterProfile(FGScopedSourceModel):
    override_settings: FGWebFilterOverrideSettings | None = None
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    feature_set: str | None = None
    inspection_mode: str | None = None
    options: list[str] = Field(default_factory=list)
    replacemsg_group: str | None = None
    ovrd_perm: str | None = None
    post_action: str | None = None
    log_all_url: str | None = None
    web_content_log: str | None = None
    web_url_log: str | None = None
    web_invalid_domain_log: str | None = None
    web_ftgd_err_log: str | None = None
    web_ftgd_quota_usage: str | None = None
    extended_log: str | None = None
    wisp: str | None = None
    wisp_algorithm: str | None = None
    https_replacemsg: str | None = None
    urlfilter_table: int | None = None
    block_invalid_url: str | None = None
    safe_search: list[str] = Field(default_factory=list)
    youtube_restrict: str | None = None
    ftgd_options: list[str] = Field(default_factory=list)
    ftgd_ovrd: list[str] = Field(default_factory=list)
    ftgd_wf: FGWebFilterFTGDSettings | None = None
    ftgd_filters: list[FGWebFilterFTGDFilter] = Field(default_factory=list)
    web_settings: "FGWebFilterWebSettings | None" = None


class FGURLFilterTable(FGScopedSourceModel):
    id: int | None = None
    vdom: str | None = "root"
    name: str | None = None
    comment: str | None = None
    one_arm_ips_urlfilter: str | None = None
    ip_addr_block: str | None = None
    ip4_mapped_ip6: str | None = None
    entries: list[FGURLFilterEntry] = Field(default_factory=list)
