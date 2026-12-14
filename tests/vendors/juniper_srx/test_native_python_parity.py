"""Parity checks for the Juniper native display-set tokenizer."""

from __future__ import annotations

import json

import pytest

pytestmark = [pytest.mark.native, pytest.mark.parity]

import fwmigrate.vendors.juniper_srx.tokenizer as tokenizer_module
from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source
from fwmigrate.vendors.juniper_srx.web_report import build_juniper_preview


_SOURCE = '''
# Quoted values, lists, and comments exercise tokenizer differences.
set system host-name "srx parity #1" # inline comment
set applications application web-custom protocol tcp
set applications application web-custom destination-port [ 443 8443 ]
set security address-book global address web 192.0.2.0/24
set security address-book global address-set web-set address [ web ]
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone untrust
set security policies from-zone trust to-zone untrust policy permit-web match source-address web-set
set security policies from-zone trust to-zone untrust policy permit-web match destination-address any
set security policies from-zone trust to-zone untrust policy permit-web match application web-custom
set security policies from-zone trust to-zone untrust policy permit-web then permit
set routing-options static route 2001:db8:20::/48 next-hop 2001:db8::1
'''


def test_juniper_native_tokenizer_and_python_fallback_produce_equal_reports(monkeypatch):
    if tokenizer_module._juniper_native is None:
        pytest.skip("Juniper native extension is not installed")

    native_result = extract_juniper_source(_SOURCE)
    native_report = build_juniper_preview(native_result, defer_details=True)
    monkeypatch.setattr(tokenizer_module, "_juniper_native", None)
    python_result = extract_juniper_source(_SOURCE)
    python_report = build_juniper_preview(python_result, defer_details=True)

    assert json.dumps(native_report, sort_keys=True, separators=(",", ":")) == json.dumps(
        python_report, sort_keys=True, separators=(",", ":")
    )
