import pytest

from tests.support.assertions import assert_source_contract as _check_source_contract


@pytest.fixture
def assert_source_contract():
    return _check_source_contract
