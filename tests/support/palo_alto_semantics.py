"""Small compatibility helpers for focused PAN-OS layer tests."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.relationships import build_relationship_result
from fwmigrate.vendors.palo_alto.transform import build_transformation_result


class PANTestSemanticView:
    """Convenience view for tests that assert one semantic layer at a time."""

    def __init__(self, config, *, relationships=None, transformations=None):
        self.relationships = relationships or build_relationship_result(config)
        self.transformations = transformations or build_transformation_result(config)
        self.static_routes = tuple(
            route
            for router in config.routing.virtual_routers
            for route in router.static_routes or ()
        ) + tuple(
            route
            for router in config.routing.logical_routers
            for vrf in router.vrfs or ()
            for route in vrf.static_routes or ()
        )

    def __getattr__(self, name):
        if hasattr(self.relationships, name):
            return getattr(self.relationships, name)
        return getattr(self.transformations, name)


def build_semantic_test_view(config, *, relationships=None, transformations=None):
    return PANTestSemanticView(
        config,
        relationships=relationships,
        transformations=transformations,
    )
