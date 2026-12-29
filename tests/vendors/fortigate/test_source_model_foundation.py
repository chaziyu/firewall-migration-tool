from pydantic import ValidationError
import pytest

from fwmigrate.vendors.fortigate.model.common.base import FGSourceModel
from fwmigrate.vendors.fortigate.model.common.scope import FGSourceScope, source_scope
from fwmigrate.vendors.fortigate.model.common.source_identity import FGSourceIdentity


def test_scope_identity_and_validation():
    scopes = [source_scope("global", None), source_scope("vdom", "root"),
              source_scope("vdom", "global"), source_scope("unknown", None)]
    assert len(set(scopes)) == 4
    assert len({FGSourceIdentity(s, "firewall address", "web") for s in scopes}) == 4
    with pytest.raises(ValidationError):
        FGSourceScope(kind="global", vdom="root")
    with pytest.raises(ValidationError):
        FGSourceScope(kind="vdom")


def test_evidence_is_independent_and_alias_aware():
    first, second = FGSourceModel(), FGSourceModel()
    first.unset_fields.add("associated-interface")
    assert first.is_unset("associated_interface")
    assert not second.unset_fields
