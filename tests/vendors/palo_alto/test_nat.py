from tests.support.analysis import read_fixture

from fwmigrate.vendors.palo_alto.model.nat.rule import PANNATRule
from tests.support.palo_alto_semantics import build_semantic_test_view
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config


def test_nat_translation_variants_are_extracted_from_source():
    config = build_panos_config(read_fixture("palo_alto/nat_pipeline_conformance.xml"))
    rules = {item.name: item for item in config.nat.rules}

    assert rules["dipp-pool-rule"].source_translation.translated_addresses == ["dipp-pool"]
    assert rules["dipp-interface-rule"].source_translation.interface == "ethernet1/1"
    assert rules["static-twice-rule"].source_translation.bi_directional == "yes"
    assert rules["dynamic-dnat-rule"].dynamic_destination_translation.distribution == "round-robin"
    assert rules["translated-port-rule"].destination_translation.translated_port == "8443"
    assert rules["disabled-no-translation"].source_translation is None


def test_nat_contract_preserves_explicit_state_scope_inventory_and_redaction(assert_source_contract):
    secret = "nat-secret-value"
    config = build_panos_config(
        f"""<config><shared><rulebase><nat><rules>
          <entry name='explicit'><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination><service>any</service><disabled>no</disabled><source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface><future-nested>keep-nested</future-nested><future-password>{secret}</future-password></interface-address></dynamic-ip-and-port></source-translation><future-field>keep</future-field></entry>
          <entry name='missing'/>
        </rules></nat></rulebase></shared></config>"""
    )
    explicit, missing = config.nat.rules

    assert isinstance(explicit, PANNATRule)
    assert explicit.service == "any"
    assert explicit.disabled == "no"
    assert missing.disabled is None
    assert missing.source_translation is None
    assert explicit.raw_extra["future-field"] == "keep"
    assert explicit.source_translation.raw_extra["interface-address"]["future-nested"] == "keep-nested"
    assert "future-nested" not in explicit.raw_extra
    assert explicit.scope.kind == "shared"
    assert_source_contract(explicit, config)
    assert secret not in str(config.model_dump())


def test_dynamic_destination_translation_preserves_explicit_translated_port():
    config = build_panos_config("""<config><shared><rulebase><nat><rules>
      <entry name='dynamic-dnat'><from><member>any</member></from><to><member>any</member></to>
        <source><member>any</member></source><destination><member>any</member></destination>
        <dynamic-destination-translation>
          <translated-address><member>backend-pool</member></translated-address>
          <translated-port>8443</translated-port>
          <distribution><round-robin/></distribution>
        </dynamic-destination-translation>
      </entry>
    </rules></nat></rulebase></shared></config>""")

    translation = config.nat.rules[0].dynamic_destination_translation
    assert translation.translated_port == "8443"
    assert "translated_port" in translation.explicit_fields
    assert "translated-port" not in translation.raw_extra


def test_destination_translation_dns_rewrite_is_typed_without_inferred_enablement():
    config = build_panos_config("""<config><shared><rulebase><nat><rules><entry name='rewrite'>
      <destination-translation><translated-address>192.0.2.5</translated-address><dns-rewrite><direction>reverse</direction><future-rewrite>keep</future-rewrite></dns-rewrite></destination-translation>
    </entry></rules></nat></rulebase></shared></config>""")
    destination = config.nat.rules[0].destination_translation
    assert destination.translated_address == "192.0.2.5"
    assert destination.dns_rewrite.enabled is None
    assert destination.dns_rewrite.direction == "reverse"
    assert destination.dns_rewrite.explicit_fields == {"direction"}
    assert destination.dns_rewrite.raw_extra["future-rewrite"] == "keep"
    assert "dns_rewrite" in destination.explicit_fields


def test_derived_nat_retains_source_scope_and_rulebase_position():
    config = build_panos_config("""<config><shared><pre-rulebase><nat><rules>
      <entry name='pre-nat'><from><member>any</member></from><to><member>any</member></to>
        <source><member>any</member></source><destination><member>any</member></destination>
      </entry>
    </rules></nat></pre-rulebase></shared></config>""")
    derived, = build_semantic_test_view(config).nat

    assert derived.source_scope is not None
    assert derived.source_scope.kind == "shared"
    assert derived.rulebase_position == "pre"
