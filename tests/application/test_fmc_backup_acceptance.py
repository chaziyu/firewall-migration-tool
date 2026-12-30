from fwmigrate.application.source.cisco_ftd.fmc.backup.acceptance import _pool_link_identities
from fwmigrate.vendors.cisco_ftd.model.base import CiscoFTDReference


def test_pool_link_parity_accepts_name_only_and_distinguishes_names():
    references = [CiscoFTDReference(name="Pool A"), CiscoFTDReference(source_id="id-1", name="Pool B")]
    preview = [{"name": "Pool A"}, {"source_id": "id-1", "name": "Pool B"}]
    assert _pool_link_identities(references) == _pool_link_identities(preview)
    assert _pool_link_identities(references) != _pool_link_identities([{"name": "Pool C"}, preview[1]])
