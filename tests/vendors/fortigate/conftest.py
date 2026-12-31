import pytest

from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


@pytest.fixture
def fortigate_tree():
    trees = []

    def parse(source):
        tree = parse_fortigate_config(source)
        trees.append(tree)
        return tree

    yield parse
    for tree in trees:
        tree.release()
