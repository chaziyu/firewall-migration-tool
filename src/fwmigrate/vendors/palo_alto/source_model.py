from dataclasses import dataclass, field
from typing import Any, Dict


@dataclass(frozen=True)
class PANOSDerivedViews:
    """Read-only views over PAN-OS source state."""

    counts: Dict[str, int] = field(default_factory=dict)
    scope_identities: tuple[str, ...] = ()
    unresolved_references: tuple[str, ...] = ()
    scope_hierarchy: Any = None
    reference_index: Any = None
    reference_resolutions: tuple[Any, ...] = ()
    shadowing: tuple[Any, ...] = ()
    interface_topology: tuple[Any, ...] = ()
    topology_relationships: tuple[Any, ...] = ()
    static_routes: tuple[Any, ...] = ()
    policy_order: tuple[Any, ...] = ()
    nat: tuple[Any, ...] = ()
    relationship_issues: tuple[Any, ...] = ()
    effective_values: tuple[Any, ...] = ()
    nat_order: tuple[Any, ...] = ()
    dependency_graph: Any = None
    relationships: Any = None
    transformations: Any = None
    effective_value_index: dict = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        object.__setattr__(
            self,
            "effective_value_index",
            {(row.identity, row.field): row.value for row in self.effective_values},
        )
