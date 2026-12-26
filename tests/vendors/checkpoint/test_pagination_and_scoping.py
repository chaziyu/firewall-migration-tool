from __future__ import annotations

import pytest

from fwmigrate.collection.checkpoint import CheckPointCollector
from fwmigrate.vendors.checkpoint.derived import build_checkpoint_derived_views
from fwmigrate.vendors.checkpoint.extraction.extractor import _merge_pages, extract_checkpoint_config
from fwmigrate.vendors.checkpoint.loader import build_rulebase_safety_map, validate_pagination
from fwmigrate.vendors.checkpoint.model.gaia import CPGaiaInterface
from fwmigrate.vendors.checkpoint.model.gateway import CPCluster, CPGateway
from fwmigrate.vendors.checkpoint.model.policy import CPAccessRule, CPPolicyPackage
from fwmigrate.vendors.checkpoint.model.source import CheckPointConfig
from fwmigrate.vendors.checkpoint.models import (
    CheckPointExportBundle, CheckPointResponse, CollectionCompletenessRecord, CollectionStatus,
)
from fwmigrate.vendors.checkpoint.r81_commands import R81_COMMAND_REGISTRY
from fwmigrate.vendors.checkpoint.transform import build_scoped_view
from fwmigrate.conversion.checkpoint_to_fortigate.options import CPFGMigrationOptions
from fwmigrate.conversion.checkpoint_source_scope import resolve_source_scope as resolve_checkpoint_source_scope
from fwmigrate.conversion.checkpoint_to_fortigate.models import CPFGFinding


class _Response:
    content = b"{}"

    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        return None

    def json(self):
        return self.data


class _Session:
    def __init__(self, api_version, data):
        self._fwmigrate_api_version = api_version
        self.data = data
        self.calls = []

    def post(self, url, *, json, **kwargs):
        self.calls.append((url, json))
        return _Response(self.data)


class _GaiaConnection:
    def __init__(self, hostname):
        self.hostname = hostname
        self.commands = []
        self.disconnected = False

    def send_command(self, command, **kwargs):
        self.commands.append(command)
        if command == "show hostname":
            return self.hostname
        if command == "show configuration":
            return "set interface eth0 ipv4-address 192.0.2.1 mask-length 24"
        return ""

    def disconnect(self):
        self.disconnected = True


@pytest.mark.parametrize("api_version", [("R81", "1.8"), ("R81.10", "1.8.1"), ("R81.20", "1.9")])
def test_rulebase_request_uses_negotiated_version_and_native_empty_page(api_version):
    release, negotiated = api_version
    session = _Session(negotiated, {"uid": "layer-1", "rulebase": [], "from": 1, "to": 0, "total": 0})
    bundle = CheckPointExportBundle(api_version=release)
    parts = []

    CheckPointCollector()._collect_command(
        session, "https://mgmt/web_api/", "show-access-rulebase",
        R81_COMMAND_REGISTRY["show-access-rulebase"], ("name", "Network"),
        bundle, parts, {"domain": "Corp", "package": "Standard", "layer": "Network", "gateway": "GW"}, {},
    )

    payload = session.calls[0][1]
    assert payload == {
        "limit": 500, "offset": 0, "details-level": "full",
        "use-object-dictionary": True, "name": "Network",
    }
    assert bundle.collection_completeness
    assert next(iter(bundle.collection_completeness.values())).complete
    assert parts[0].status == CollectionStatus.SUCCESS_EMPTY.value


def test_older_negotiated_api_omits_object_dictionary_capability():
    session = _Session("1.7", {"uid": "layer-1", "rulebase": [], "from": 1, "to": 0, "total": 0})
    CheckPointCollector()._collect_command(
        session, "https://mgmt/web_api/", "show-access-rulebase",
        R81_COMMAND_REGISTRY["show-access-rulebase"], ("name", "Network"),
        CheckPointExportBundle(), [], {"domain": "Corp", "package": None, "layer": "Network", "gateway": None}, {},
    )
    assert "use-object-dictionary" not in session.calls[0][1]


def test_threat_and_https_requests_use_documented_layer_selectors():
    bundle = CheckPointExportBundle(responses=[
        CheckPointResponse(command="show-packages", domain="Corp", data={"objects": [
            {"uid": "pkg-1", "name": "Standard", "threat-layers": [{"uid": "tl-1", "name": "TP"}]},
        ]}),
        CheckPointResponse(command="show-threat-layers", domain="Corp", data={"threat-layers": [
            {"uid": "tl-1", "name": "TP"},
        ]}),
        CheckPointResponse(command="show-threat-rulebase", domain="Corp", layer="TP", layer_uid="tl-1", data={
            "rulebase": [{"uid": "tr-1", "type": "threat-rule", "name": "Inspect"}],
        }),
    ])
    options = {"domain": "Corp", "package": "Standard", "layer": None, "gateway": None}
    threat_selectors = CheckPointCollector._plan_selectors(
        "show-threat-rulebase", R81_COMMAND_REGISTRY["show-threat-rulebase"], bundle, options,
    )
    exception_selectors = CheckPointCollector._plan_selectors(
        "show-threat-rule-exception-rulebase", R81_COMMAND_REGISTRY["show-threat-rule-exception-rulebase"], bundle, options,
    )
    https_selectors = CheckPointCollector._plan_selectors(
        "show-https-rulebase", R81_COMMAND_REGISTRY["show-https-rulebase"], bundle, options,
    )
    assert threat_selectors == [{"name": "TP", "_layer_uid": "tl-1"}]
    assert exception_selectors == [{"name": "TP", "rule_name": "tr-1", "_layer_uid": "tl-1", "_rule_uid": "tr-1"}]
    assert https_selectors == [None]

    access_bundle = CheckPointExportBundle(responses=[
        CheckPointResponse(command="show-packages", domain="Corp", data={"objects": [
            {"uid": "pkg-1", "name": "Standard", "access-layers": [{"uid": "layer-1", "name": "Network"}]},
        ]}),
        CheckPointResponse(command="show-access-layers", domain="Corp", data={"objects": [
            {"uid": "layer-1", "name": "Network"}, {"uid": "layer-2", "name": "Other"},
        ]}),
    ])
    layer_options = {**options, "layer": "Network"}
    access_spec = R81_COMMAND_REGISTRY["show-access-rulebase"]
    assert CheckPointCollector._plan_selectors("show-access-rulebase", access_spec, access_bundle, layer_options) == [("name", "Network")]
    assert CheckPointCollector._plan_selectors("show-access-rulebase", access_spec, access_bundle, {**layer_options, "layer": "Other"}) == []
    scope = CheckPointCollector._response_scope(access_spec, layer_options, ("name", "Network"), access_bundle)
    assert (scope["package_uid"], scope["layer_uid"]) == ("pkg-1", "layer-1")


def test_threat_layers_extract_and_exception_pages_keep_parent_identity():
    bundle = CheckPointExportBundle(responses=[
        CheckPointResponse(command="show-threat-layers", data={"threat-layers": [
            {"uid": "tl-1", "name": "TP", "type": "threat-layer"},
        ]}),
        CheckPointResponse(command="show-threat-rule-exception-rulebase", layer="TP", parent_rule_uid="tr-1", data={
            "rulebase": [{"uid": "ex-1", "type": "threat-rule-exception", "name": "Exception 1"}],
        }),
        CheckPointResponse(command="show-threat-rule-exception-rulebase", layer="TP", parent_rule_uid="tr-2", data={
            "rulebase": [{"uid": "ex-2", "type": "threat-rule-exception", "name": "Exception 2"}],
        }),
    ])
    result = extract_checkpoint_config(bundle)
    assert [layer.uid for layer in result.config.threat_layers] == ["tl-1"]
    assert {item.uid for item in result.config.threat_rule_exceptions} == {"ex-1", "ex-2"}
    assert {item.parent_rule_uid for item in result.collection if item.command == "show-threat-rule-exception-rulebase"} == {"tr-1", "tr-2"}


def test_standalone_mds_tenant_and_global_domain_selectors_fail_closed():
    domains_spec = R81_COMMAND_REGISTRY["show-domains"]
    object_spec = R81_COMMAND_REGISTRY["show-hosts"]
    global_spec = R81_COMMAND_REGISTRY["show-global-assignments"]
    empty = CheckPointExportBundle(responses=[CheckPointResponse(
        command="show-domains", data={"objects": []}, **{"from": 1, "to": 0, "total": 0},
    )])
    assert CheckPointCollector._plan_selectors("show-domains", domains_spec, empty, {"domain": None}) == [None]
    assert CheckPointCollector._plan_selectors("show-hosts", object_spec, empty, {"domain": None}) == [None]

    domains = CheckPointExportBundle(responses=[CheckPointResponse(
        command="show-domains", data={"objects": [
            {"uid": "dom-1", "name": "Tenant-1", "type": "domain"},
            {"uid": "global-1", "name": "Global Domain", "type": "global-domain"},
        ]},
    )])
    assert CheckPointCollector._plan_selectors("show-hosts", object_spec, domains, {
        "domain": None, "_domain_ambiguous": True,
    }) == []
    assert CheckPointCollector._plan_selectors("show-hosts", object_spec, domains, {
        "domain": None, "_domain_unknown": True,
    }) == []
    assert CheckPointCollector._plan_selectors("show-global-assignments", global_spec, domains, {
        "domain": "Tenant-1",
    }) == []
    assert CheckPointCollector._plan_selectors("show-global-assignments", global_spec, domains, {
        "domain": "Global Domain",
    }) == [None]

    explicit_tenant = CheckPointExportBundle(domain_name="Tenant-1", domain_type="domain")
    assert CheckPointCollector._plan_selectors("show-global-assignments", global_spec, explicit_tenant, {
        "domain": "Tenant-1",
    }) == []


def test_package_projection_excludes_unowned_rules_when_multiple_packages_exist():
    config = CheckPointConfig(
        policy_packages=[CPPolicyPackage(uid="pkg-1", name="One"), CPPolicyPackage(uid="pkg-2", name="Two")],
        access_rules=[
            CPAccessRule(uid="r1", package="One"),
            CPAccessRule(uid="r2", package="Two"),
            CPAccessRule(uid="unknown", package=None),
        ],
    )
    scoped, finding = resolve_checkpoint_source_scope(config, CPFGMigrationOptions(policy_package="One"), finding_type=CPFGFinding)
    assert finding is None
    assert [rule.uid for rule in scoped.access_rules] == ["r1"]


def test_inconsistent_page_is_rejected_before_next_offset():
    session = _Session("1.9", {"rulebase": [{"uid": "r1"}], "from": 2, "to": 2, "total": 3})
    bundle = CheckPointExportBundle()
    CheckPointCollector()._collect_command(
        session, "https://mgmt/web_api/", "show-access-rulebase",
        R81_COMMAND_REGISTRY["show-access-rulebase"], ("name", "Network"),
        bundle, [], {"domain": "Corp", "package": "Standard", "layer": "Network", "gateway": None}, {},
    )
    assert len(session.calls) == 1
    assert next(iter(bundle.collection_completeness.values())).complete is False


def test_missing_or_repeated_native_pages_fail_but_legacy_single_page_stays_compatible():
    repeated = [
        CheckPointResponse(command="show-access-rulebase", layer="Network", data={"rulebase": [{"uid": "r1"}]}, **{"from": 1, "to": 1, "total": 1}),
        CheckPointResponse(command="show-access-rulebase", layer="Network", data={"rulebase": [{"uid": "r1"}]}, **{"from": 1, "to": 1, "total": 1}),
    ]
    assert validate_pagination(repeated)[0] is False
    legacy = [CheckPointResponse(command="show-access-rulebase", layer="Network", data={"rulebase": [{"uid": "r1"}]})]
    assert validate_pagination(legacy) == (True, None)


def test_later_page_object_dictionary_and_manifest_failure_are_preserved():
    pages = [
        CheckPointResponse(command="show-access-rulebase", layer="Network", data={"objects-dictionary": {"h1": {"uid": "h1", "name": "one", "type": "host"}}, "rulebase": [{"uid": "r1", "type": "access-rule"}]}, **{"from": 1, "to": 1, "total": 2}),
        CheckPointResponse(command="show-access-rulebase", layer="Network", data={"objects-dictionary": {"h2": {"uid": "h2", "name": "two", "type": "host"}}, "rulebase": [{"uid": "r2", "type": "access-rule"}]}, **{"from": 2, "to": 2, "total": 2}),
    ]
    merged = _merge_pages(pages)
    assert set(merged.data["objects-dictionary"]) == {"h1", "h2"}

    bundle = CheckPointExportBundle(
        responses=pages,
        collection_completeness={"failed": CollectionCompletenessRecord(
            command="show-access-rulebase", layer="Network", status=CollectionStatus.API_ERROR,
            complete=False, error_message="Later page failed.",
        )},
    )
    result = extract_checkpoint_config(bundle)
    assert {obj.uid for obj in result.config.hosts} == {"h1", "h2"}
    diag = next(item for item in result.collection if item.command == "show-access-rulebase")
    assert not diag.complete
    assert diag.status == CollectionStatus.API_ERROR
    assert not next(iter(build_rulebase_safety_map(bundle).values())).complete


def test_gaia_records_require_one_selected_identity_and_reject_wrong_peer():
    config = CheckPointConfig(
        gateways=[CPGateway(uid="gw-1", name="GW-A")],
        gaia_interfaces=[
            CPGaiaInterface(uid="if-1", name="eth0", gateway="GW-A"),
            CPGaiaInterface(uid="if-2", name="eth0", gateway="GW-B"),
        ],
    )
    derived = build_checkpoint_derived_views(config)
    wrong_peer = build_scoped_view(config, derived, gateway="GW-A", gaia_gateway="GW-B")
    assert not wrong_peer.gaia_interfaces
    assert any("not the selected gateway" in issue for issue in wrong_peer.issues)

    selected = build_scoped_view(config, derived, gateway="GW-A", gaia_gateway="GW-A")
    assert [item.gateway for item in selected.gaia_interfaces] == ["GW-A"]


def test_gaia_member_selection_isolated_within_cluster_and_domain_identity_required_when_ambiguous():
    config = CheckPointConfig(
        gateways=[
            CPGateway(uid="member-1", name="Member-1", domain="Corp"),
            CPGateway(uid="member-2", name="Member-2", domain="Corp"),
            CPGateway(uid="same-name-other-domain", name="Shared-GW", domain="Other"),
        ],
        clusters=[CPCluster(uid="cluster-1", name="Cluster-1", domain="Corp", members=[
            {"uid": "member-1", "name": "Member-1"}, {"uid": "member-2", "name": "Member-2"},
        ])],
        gaia_interfaces=[
            CPGaiaInterface(uid="if-1", name="eth0", domain="Corp", gateway="Member-1", gateway_uid="member-1", cluster_member="Member-1"),
            CPGaiaInterface(uid="if-2", name="eth0", domain="Corp", gateway="Member-2", gateway_uid="member-2", cluster_member="Member-2"),
        ],
    )
    derived = build_checkpoint_derived_views(config)
    member = build_scoped_view(config, derived, domain="Corp", gateway="Cluster-1", gaia_gateway="member-1")
    assert [item.uid for item in member.gaia_interfaces] == ["if-1"]

    ambiguous_legacy = CheckPointConfig(
        gateways=[CPGateway(uid="gw-a", name="Shared-GW", domain="Corp"),
                  CPGateway(uid="gw-b", name="Shared-GW", domain="Other")],
        gaia_interfaces=[CPGaiaInterface(uid="if-legacy", name="eth0", gateway="Shared-GW")],
    )
    legacy_view = build_scoped_view(
        ambiguous_legacy, build_checkpoint_derived_views(ambiguous_legacy),
        domain="Corp", gateway="Shared-GW",
    )
    assert not legacy_view.gaia_interfaces


def test_live_gaia_collection_requires_verified_host_and_records_scope():
    connection = _GaiaConnection("other-host")
    bundle = CheckPointExportBundle(
        selected_domain="Corp", selected_domain_uid="dom-1",
        responses=[CheckPointResponse(command="show-gateways-and-servers", data={"objects": [
            {"uid": "gw-1", "name": "GW-A", "type": "simple-gateway"},
        ]})],
    )
    parts = []
    collector = CheckPointCollector(gaia_connection_factory=lambda **kwargs: connection)
    collector._collect_gaia(bundle=bundle, parts=parts, options={
        "gateway": "GW-A", "gaia_member": None, "gaia_host": "192.0.2.10",
        "gaia_port": 22, "gaia_username": "reader", "gaia_password": "secret",
    })
    assert connection.commands == ["show hostname"]
    assert connection.disconnected
    assert not any(item["command"] == "gaia/show-configuration" for item in bundle.gaia_responses)
    assert bundle.gaia_responses[0]["collection_status"] == CollectionStatus.API_ERROR.value
    assert "secret" not in str(bundle.gaia_responses)

    connection = _GaiaConnection("GW-A")
    bundle.gaia_responses.clear()
    collector = CheckPointCollector(gaia_connection_factory=lambda **kwargs: connection)
    collector._collect_gaia(bundle=bundle, parts=[], options={
        "gateway": "GW-A", "gaia_member": None, "gaia_host": "192.0.2.10",
        "gaia_port": 22, "gaia_username": "reader", "gaia_password": "secret",
    })
    config_record = next(item for item in bundle.gaia_responses if item["command"] == "gaia/show-configuration")
    assert config_record["gateway"] == "GW-A"
    assert config_record["gateway_uid"] == "gw-1"
    assert config_record["domain_uid"] == "dom-1"

    cluster_connection = _GaiaConnection("Member-A")
    cluster_bundle = CheckPointExportBundle(responses=[CheckPointResponse(
        command="show-gateways-and-servers", data={"objects": [{
            "uid": "cluster-1", "name": "Cluster-A", "type": "cluster",
            "members": [{"uid": "member-a", "name": "Member-A"}],
        }]},
    )])
    CheckPointCollector(gaia_connection_factory=lambda **kwargs: cluster_connection)._collect_gaia(
        bundle=cluster_bundle, parts=[], options={
            "gateway": "cluster-1", "gaia_member": "member-a", "gaia_host": "192.0.2.20",
            "gaia_port": 22, "gaia_username": "reader", "gaia_password": "secret",
        },
    )
    cluster_config = next(item for item in cluster_bundle.gaia_responses if item["command"] == "gaia/show-configuration")
    assert cluster_config["gateway"] == "Member-A"
    assert cluster_config["gateway_uid"] == "cluster-1"
    assert cluster_config["cluster_member"] == "member-a"
