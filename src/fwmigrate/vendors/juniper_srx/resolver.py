"""Reference and dependency resolver for Junos SRX configuration objects."""

from __future__ import annotations

from typing import Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from fwmigrate.vendors.juniper_srx.model import (
    JuniperAddress,
    JuniperAddressBook,
    JuniperAddressSet,
    JuniperContextConfig,
)
from fwmigrate.vendors.juniper_srx.provenance import is_effective_candidate
from fwmigrate.vendors.juniper_srx.builtin_applications import (
    PREDEFINED_APPLICATIONS,
    PREDEFINED_APPLICATION_SETS,
)


class ResolvedAddressReference(BaseModel):
    name: str
    original_name: str
    address_book: str
    is_group: bool = False
    is_builtin_any: bool = False
    builtin_type: Optional[str] = None  # "any", "any-ipv4", "any-ipv6"
    address: Optional[JuniperAddress] = None
    address_set: Optional[JuniperAddressSet] = None
    resolved_members: List[str] = Field(default_factory=list)
    has_cycle: bool = False
    is_unresolved: bool = False
    resolution_status: str = "RESOLVED"
    reason: Optional[str] = None
    candidate_target_paths: List[str] = Field(default_factory=list)


BUILTIN_ADDRESS_KEYWORDS = {
    "any": "any",
    "any-ipv4": "any-ipv4",
    "any-ipv6": "any-ipv6",
}

class JuniperReferenceResolver:
    """Resolves cross-object references according to Junos scope and hierarchy rules."""

    def __init__(self, context: JuniperContextConfig, effective_lookup=None) -> None:
        self.context = context
        self.effective_lookup = effective_lookup
        self.scope = context.name if context.context_type == "root" else f"{context.context_type} {context.name}"
        self._address_set_cache: Dict[Tuple[int, str], Tuple[List[str], bool]] = {}
        self.unverified_applications: Set[str] = set()
        # Precompute zone -> address book attachment map
        self.zone_to_book: Dict[str, str] = {}
        self.zone_to_books: Dict[str, List[str]] = {}
        self.legacy_books_by_zone: Dict[str, str] = {}
        for book_name, book in self.context.address_books.items():
            if book.source_attributes.get("legacy_zone_local"):
                zone = str(book.source_attributes.get("legacy_zone") or book.name.removeprefix("zone-local:"))
                self.legacy_books_by_zone[zone] = book_name
                continue
            for z in book.attached_zones:
                self.zone_to_books.setdefault(z, []).append(book_name)
                self.zone_to_book.setdefault(z, book_name)

    def resolve_policy_source(
        self, from_zone: Optional[str], reference: str
    ) -> ResolvedAddressReference:
        """Resolve address reference in source of a policy scoped to a zone."""
        return self._resolve_address_in_zone(from_zone, reference)

    def resolve_policy_destination(
        self, to_zone: Optional[str], reference: str
    ) -> ResolvedAddressReference:
        """Resolve address reference in destination of a policy scoped to a zone."""
        return self._resolve_address_in_zone(to_zone, reference)

    def resolve_global_policy(self, reference: str) -> ResolvedAddressReference:
        """Global policies resolve address references strictly against the global address book."""
        return self._resolve_in_book("global", reference)

    def resolve_nat(self, reference: str) -> ResolvedAddressReference:
        """Junos NAT rule address-name references resolve strictly against the global address book."""
        return self._resolve_in_book("global", reference)

    def _resolve_address_in_zone(
        self, zone: Optional[str], reference: str
    ) -> ResolvedAddressReference:
        ref_lower = reference.lower()
        if ref_lower in BUILTIN_ADDRESS_KEYWORDS:
            return ResolvedAddressReference(
                name=reference,
                original_name=reference,
                address_book="global",
                is_builtin_any=True,
                builtin_type=ref_lower,
            )

        # 1. Search a modern attached address book before the global book.
        if zone:
            attached_books = self.zone_to_books.get(zone, ())
            if zone in self.context.zones and len(attached_books) > 1:
                candidates = [self._resolve_in_book(book_name, reference) for book_name in attached_books]
                candidates = [candidate for candidate in candidates if not candidate.is_unresolved]
                paths = [path for candidate in candidates
                         if (path := self._address_candidate_path(candidate))]
                return ResolvedAddressReference(
                    name=reference, original_name=reference, address_book="unknown",
                    is_unresolved=True, resolution_status="AMBIGUOUS",
                    reason=f"Zone {zone} has multiple attached address books; the source does not identify a unique lookup scope.",
                    candidate_target_paths=paths,
                )
            if zone in self.context.zones and attached_books:
                res = self._resolve_in_book(attached_books[0], reference)
                if not res.is_unresolved:
                    legacy_name = self.legacy_books_by_zone.get(zone)
                    legacy_candidate = self._resolve_in_book(legacy_name, reference) if legacy_name else None
                    legacy_path = (self._address_candidate_path(legacy_candidate)
                                   if legacy_candidate and not legacy_candidate.is_unresolved else None)
                    attached_path = self._address_candidate_path(res)
                    if legacy_path and attached_path:
                        return ResolvedAddressReference(
                            name=reference, original_name=reference, address_book="unknown",
                            is_unresolved=True, resolution_status="AMBIGUOUS",
                            reason="The reference exists in both legacy zone-local and modern attached books; source release is unknown.",
                            candidate_target_paths=[legacy_path, attached_path],
                        )
                    return res

        # Legacy zone-local books were removed in Junos 12.1. The source
        # configuration often does not include the installed release, so a
        # unique legacy-only match is retained as a candidate and explicitly
        # marked unverified. It must not be used as a decisive match.
        legacy = None
        if zone and zone in self.context.zones:
            legacy_book_name = self.legacy_books_by_zone.get(zone)
            if legacy_book_name:
                legacy = self._resolve_in_book(legacy_book_name, reference)
                if legacy.is_unresolved:
                    legacy = None

        # 2. Global is the valid fallback in modern address-book syntax.
        res = self._resolve_in_book("global", reference)
        if legacy is not None and not res.is_unresolved:
            legacy_path = self._address_candidate_path(legacy)
            global_path = self._address_candidate_path(res)
            if legacy_path and global_path and legacy_path != global_path:
                return ResolvedAddressReference(
                    name=reference, original_name=reference, address_book="unknown",
                    is_unresolved=True, resolution_status="AMBIGUOUS",
                    reason="The same reference exists in both a legacy zone-local and global address book; source release is unknown.",
                    candidate_target_paths=[legacy_path, global_path],
                )
        if legacy is not None:
            legacy.is_unresolved = True
            legacy.resolution_status = "UNVERIFIED"
            legacy.reason = "Legacy zone-local address-book syntax is release-dependent; the source release is unknown."
            legacy_path = self._address_candidate_path(legacy)
            legacy.candidate_target_paths = [legacy_path] if legacy_path else []
            return legacy
        if not res.is_unresolved:
            return res

        # If not in zone-attached book or global book, address is unresolved in this zone scope
        return ResolvedAddressReference(
            name=reference,
            original_name=reference,
            address_book="unknown",
            is_unresolved=True,
            resolution_status="UNRESOLVED",
        )

    def _address_candidate_path(self, result: ResolvedAddressReference) -> Optional[str]:
        source_book = self.context.address_books.get(result.address_book)
        legacy_zone = (source_book.source_attributes.get("legacy_zone")
                       if source_book and source_book.source_attributes.get("legacy_zone_local") else None)
        if legacy_zone:
            kind = "address-set" if result.is_group else "address"
            return (f"security zones security-zone {legacy_zone} address-book "
                    f"{kind} {result.original_name}")
        if result.address is not None:
            return f"security address-book {result.address_book} address {result.original_name}"
        if result.address_set is not None or result.is_group:
            return f"security address-book {result.address_book} address-set {result.original_name}"
        return None

    def _resolve_in_book(
        self, book_name: str, reference: str
    ) -> ResolvedAddressReference:
        ref_lower = reference.lower()
        if ref_lower in BUILTIN_ADDRESS_KEYWORDS:
            return ResolvedAddressReference(
                name=reference,
                original_name=reference,
                address_book=book_name,
                is_builtin_any=True,
                builtin_type=ref_lower,
            )

        book = self.context.address_books.get(book_name)
        if not book:
            if self._effective(("security", "address-book", book_name, "address", reference)):
                return ResolvedAddressReference(name=reference, original_name=reference, address_book=book_name)
            if self._effective(("security", "address-book", book_name, "address-set", reference)):
                return ResolvedAddressReference(name=reference, original_name=reference,
                                                address_book=book_name, is_group=True)
            return ResolvedAddressReference(
                name=reference,
                original_name=reference,
                address_book=book_name,
                is_unresolved=True,
                resolution_status="UNRESOLVED",
            )

        # Canonical name handling: prefix context if non-root, and book name if non-global book
        if self.context.name != "root":
            canonical_name = (
                f"{self.context.name}__{reference}"
                if book_name == "global"
                else f"{self.context.name}__{book_name}__{reference}"
            )
        else:
            canonical_name = (
                reference if book_name == "global" else f"{book_name}__{reference}"
            )

        # Check address object
        legacy_zone = (str(book.source_attributes.get("legacy_zone") or book.name.removeprefix("zone-local:"))
                       if book.source_attributes.get("legacy_zone_local") else None)
        address_path = (("security", "zones", "security-zone", legacy_zone, "address-book", "address", reference)
                        if legacy_zone else ("security", "address-book", book_name, "address", reference))
        if (reference in book.addresses and self._object_is_effective(book.addresses[reference])
                and self._explicit_effective(address_path)):
            candidate_path = self._address_candidate_path(ResolvedAddressReference(
                name=canonical_name, original_name=reference, address_book=book_name,
                address=book.addresses[reference],
            ))
            return ResolvedAddressReference(
                name=canonical_name,
                original_name=reference,
                address_book=book_name,
                is_group=False,
                address=book.addresses[reference],
                candidate_target_paths=[candidate_path] if candidate_path else [],
            )

        if self._effective(("security", "address-book", book_name, "address", reference)):
            return ResolvedAddressReference(
                name=reference, original_name=reference, address_book=book_name,
                candidate_target_paths=[f"security address-book {book_name} address {reference}"],
            )

        # Check address-set
        set_path = (("security", "zones", "security-zone", legacy_zone, "address-book", "address-set", reference)
                    if legacy_zone else ("security", "address-book", book_name, "address-set", reference))
        if (reference in book.address_sets and self._object_is_effective(book.address_sets[reference])
                and self._explicit_effective(set_path)):
            aset = book.address_sets[reference]
            members, has_cycle = self.expand_address_set(book, reference)
            candidate_path = self._address_candidate_path(ResolvedAddressReference(
                name=canonical_name, original_name=reference, address_book=book_name,
                is_group=True, address_set=aset,
            ))
            return ResolvedAddressReference(
                name=canonical_name,
                original_name=reference,
                address_book=book_name,
                is_group=True,
                address_set=aset,
                resolved_members=members,
                has_cycle=has_cycle,
                candidate_target_paths=[candidate_path] if candidate_path else [],
            )

        if self._effective(("security", "address-book", book_name, "address-set", reference)):
            return ResolvedAddressReference(
                name=reference, original_name=reference, address_book=book_name, is_group=True,
                candidate_target_paths=[f"security address-book {book_name} address-set {reference}"],
            )

        return ResolvedAddressReference(
            name=reference,
            original_name=reference,
            address_book=book_name,
            is_unresolved=True,
            resolution_status="UNRESOLVED",
        )

    def expand_address_set(
        self, book: JuniperAddressBook, set_name: str
    ) -> Tuple[List[str], bool]:
        """
        Recursively expand nested address sets with cycle detection.
        Returns (list of member names, has_cycle boolean).
        """
        resolved_members: List[str] = []
        has_cycle = False

        def _dfs(current_set_name: str, active_sets: Set[str]) -> None:
            nonlocal has_cycle
            cache_key = (id(book), current_set_name)
            if current_set_name in active_sets:
                has_cycle = True
                return
            cached = self._address_set_cache.get(cache_key)
            if cached is not None:
                for member in cached[0]:
                    if member not in resolved_members:
                        resolved_members.append(member)
                has_cycle = has_cycle or cached[1]
                return

            aset = book.address_sets.get(current_set_name)
            if not aset:
                return

            branch_members: List[str] = []
            branch_has_cycle = False
            for m in aset.members:
                member_path = ("security", "address-book", book.name, "address-set", current_set_name,
                               "address" if m.member_type == "address" else "address-set", m.name)
                if (not self._member_is_effective(aset, m)
                        or not self.source_path_is_effective(member_path)):
                    continue
                if m.member_type == "address":
                    # Canonical member name
                    if self.context.name != "root":
                        m_canonical = (
                            f"{self.context.name}__{m.name}"
                            if book.name == "global"
                            else f"{self.context.name}__{book.name}__{m.name}"
                        )
                    else:
                        m_canonical = (
                            m.name if book.name == "global" else f"{book.name}__{m.name}"
                        )
                    if m_canonical not in branch_members:
                        branch_members.append(m_canonical)
                elif m.member_type == "address-set":
                    before = len(resolved_members)
                    _dfs(m.name, active_sets | {current_set_name})
                    branch_has_cycle = branch_has_cycle or has_cycle
                    branch_members.extend(
                        member for member in resolved_members[before:]
                        if member not in branch_members
                    )

            if not branch_has_cycle:
                self._address_set_cache[cache_key] = (list(branch_members), False)
            for member in branch_members:
                if member not in resolved_members:
                    resolved_members.append(member)
            has_cycle = has_cycle or branch_has_cycle

        _dfs(set_name, set())
        return resolved_members, has_cycle

    @staticmethod
    def _member_is_effective(parent, member) -> bool:
        history = parent.member_candidate_history.get(member.member_type, [])
        if not history:
            return JuniperReferenceResolver._object_is_effective(member)
        return any(c.value == member.name and is_effective_candidate(c) for c in history)

    def resolve_application(self, reference: str) -> Tuple[bool, bool, Optional[str]]:
        """
        Check if application/application-set reference exists.
        Returns (is_app, is_app_set, canonical_name).
        """
        if reference in ("any", "junos-any"):
            return False, False, "any"

        if reference in PREDEFINED_APPLICATIONS:
            return True, False, reference

        if reference in PREDEFINED_APPLICATION_SETS:
            return False, True, reference

        if reference.lower().startswith(("junos-", "junos:")):
            self.unverified_applications.add(reference)
            return False, False, None

        ctx_prefix = f"{self.context.name}__" if self.context.name != "root" else ""

        if (reference in self.context.applications and self._object_is_effective(self.context.applications[reference])
                and self._explicit_effective(("applications", "application", reference))):
            return True, False, f"{ctx_prefix}{reference}"

        if self._effective(("applications", "application", reference)):
            return True, False, f"{ctx_prefix}{reference}"

        if (reference in self.context.application_sets and self._object_is_effective(self.context.application_sets[reference])
                and self._explicit_effective(("applications", "application-set", reference))):
            return False, True, f"{ctx_prefix}{reference}"

        if self._effective(("applications", "application-set", reference)):
            return False, True, f"{ctx_prefix}{reference}"

        return False, False, None

    def is_unverified_application(self, reference: str) -> bool:
        return reference in self.unverified_applications

    def resolve_scheduler(self, reference: str):
        return self._lookup(self.context.schedulers, reference, ("schedulers", "scheduler", reference))

    def resolve_nat_pool(self, reference: str, nat_type: str):
        pools = self.context.nat.source_pools if nat_type == "source" else self.context.nat.destination_pools
        return self._lookup(pools, reference, ("security", "nat", nat_type, "pool", reference))

    def resolve_routing_instance(self, reference: str):
        if reference.lower() == "default":
            return True
        return self._lookup(self.context.routing_instances, reference, ("routing-instances", reference))

    def resolve_interface(self, reference: str):
        interface_path = ("interfaces", reference)
        if "." in reference:
            parent, unit = reference.rsplit(".", 1)
            interface_path = ("interfaces", parent, "unit", unit)
            interface = self.context.interfaces.get(parent)
            if interface and unit in interface.units and self._explicit_effective(interface_path):
                return interface.units[unit]
            if self._effective(interface_path):
                return True
        else:
            interface = self.context.interfaces.get(reference)
            if interface and self._explicit_effective(interface_path):
                return interface
        if self._effective(("interfaces", reference)):
            return True
        return None

    def resolve_zone(self, reference: str):
        path = ("security", "zones", "security-zone", reference)
        zone = self.context.zones.get(reference)
        return zone if zone and self._explicit_effective(path) else (True if self._effective(path) else None)

    def resolve_apbr_named(self, reference: str, kind: str):
        collection = getattr(self.context.apbr, {
            "metrics-profile": "metrics_profiles", "active-probe-params": "active_probe_params",
            "passive-probe-params": "passive_probe_params", "multipath-rule": "multipath_rules",
            "overlay-path": "overlay_paths", "destination-path-group": "destination_path_groups",
            "sla-rule": "sla_rules",
        }.get(kind, ""), {})
        return self._lookup(collection, reference,
                            ("security", "advance-policy-based-routing", kind, reference))

    def resolve_ike_policy(self, reference: str):
        return self._lookup(self.context.vpn.ike_policies, reference, ("security", "ike", "policy", reference))
    def resolve_ike_gateway(self, reference: str):
        return self._lookup(self.context.vpn.ike_gateways, reference, ("security", "ike", "gateway", reference))
    def resolve_ike_proposal(self, reference: str):
        return self._lookup(self.context.vpn.ike_proposals, reference, ("security", "ike", "proposal", reference))
    def resolve_ipsec_policy(self, reference: str):
        return self._lookup(self.context.vpn.ipsec_policies, reference, ("security", "ipsec", "policy", reference))
    def resolve_ipsec_proposal(self, reference: str):
        return self._lookup(self.context.vpn.ipsec_proposals, reference, ("security", "ipsec", "proposal", reference))
    def resolve_ipsec_vpn(self, reference: str):
        return self._lookup(self.context.vpn.ipsec_vpns, reference, ("security", "ipsec", "vpn", reference))
    def resolve_access_profile(self, reference: str):
        return self._lookup(self.context.access_profiles, reference, ("access", "profile", reference))
    def resolve_remote_access_client_config(self, reference: str):
        return self._lookup(self.context.remote_access.client_configs, reference,
                            ("security", "remote-access", "client-config", reference))
    def resolve_apbr_overlay_path(self, reference: str):
        return self._lookup(self.context.apbr.overlay_paths, reference,
                            ("security", "advance-policy-based-routing", "overlay-path", reference))

    def _effective(self, *paths, context=None):
        if not self.effective_lookup:
            return False
        context = self.scope if context is None else context
        if hasattr(self.effective_lookup, "contains_effective_path"):
            return self.effective_lookup.contains_effective_path(context, *paths)
        return bool(self.effective_lookup.contains(context, *paths))

    def source_path_is_effective(self, path, context=None):
        if not self.effective_lookup or not getattr(self.effective_lookup, "has_source", False):
            return True
        context = self.scope if context is None else context
        if hasattr(self.effective_lookup, "path_is_effective"):
            return self.effective_lookup.path_is_effective(context, path)
        return not self.effective_lookup.hierarchy_is_inactive(context, path)

    def source_reference_is_effective(self, *paths):
        return any(self.source_path_is_effective(path) for path in paths)

    @staticmethod
    def policy_reference_paths(policy, field, reference):
        base = ("security", "policies")
        if policy.policy_scope == "global":
            bases = (base + ("global", "policy", policy.name),)
        else:
            from_zones = policy.from_zones or ([policy.from_zone] if policy.from_zone else [])
            to_zones = policy.to_zones or ([policy.to_zone] if policy.to_zone else [])
            bases = tuple(base + ("from-zone", source, "to-zone", target, "policy", policy.name)
                          for source in from_zones for target in to_zones)
        tails = {
            "from-zone": ("match", "from-zone", reference),
            "to-zone": ("match", "to-zone", reference),
            "source-address": ("match", "source-address", reference),
            "destination-address": ("match", "destination-address", reference),
            "application": ("match", "application", reference),
            "scheduler": ("scheduler-name", reference),
            "vpn-reference": ("then", "permit", "tunnel", "ipsec-vpn", reference),
        }
        if field in policy.security_profile_references:
            tails[field] = ("then", "permit", "application-services", field, reference)
        tail = tails.get(field)
        return tuple(path + tail for path in bases) if tail else bases if field == "policy" else ()

    def policy_reference_is_effective(self, policy, field, reference):
        paths = self.policy_reference_paths(policy, field, reference)
        if field == "vpn-reference":
            paths += tuple(path[:-5] + ("then", "permit", "ipsec-vpn", reference)
                           for path in paths)
        return self.source_reference_is_effective(*paths)

    def policy_is_effective(self, policy):
        return self.source_reference_is_effective(*self.policy_reference_paths(policy, "policy", ""))

    def vpn_reference_is_effective(self, source_type, name, field, reference):
        base = {
            "ike-gateway": ("security", "ike", "gateway", name),
            "ike-policy": ("security", "ike", "policy", name),
            "ipsec-policy": ("security", "ipsec", "policy", name),
            "ipsec-vpn": ("security", "ipsec", "vpn", name),
        }[source_type]
        tails = {
            ("ike-gateway", "ike-policy"): ("ike-policy", reference),
            ("ike-gateway", "certificate"): ("certificate", reference),
            ("ike-policy", "certificate"): ("certificate", "local-certificate", reference),
            ("ike-policy", "proposal"): ("proposals", reference),
            ("ipsec-policy", "proposal"): ("proposals", reference),
            ("ipsec-vpn", "ike-gateway"): ("ike", "gateway", reference),
            ("ipsec-vpn", "ipsec-policy"): ("ike", "ipsec-policy", reference),
            ("ipsec-vpn", "bind-interface"): ("bind-interface", reference),
            ("ipsec-vpn", "source-interface"): ("vpn-monitor", "source-interface", reference),
        }
        return self.source_path_is_effective(base + tails[(source_type, field)])

    def resolve_certificate(self, reference, certificates):
        certificate = certificates.get(reference) if reference else None
        path = ("security", "pki", "local-certificate", reference)
        if certificate is not None and self.source_path_is_effective(path, "root"):
            return certificate
        return True if self._effective(path, context="root") else None

    def nat_reference_is_effective(self, nat_type, rule_set, rule, field, reference):
        if field == "pool-routing-instance":
            return self.source_path_is_effective(("security", "nat", nat_type, "pool", rule_set,
                                                  "routing-instance", reference))
        base = ("security", "nat", nat_type, "rule-set", rule_set)
        if field in {"pool", "prefix-name", "source-address-name", "destination-address-name"}:
            base += ("rule", rule)
            tails = {
                "pool": ("then", {"source": "source-nat", "destination": "destination-nat"}.get(nat_type, "static-nat"), "pool", reference),
                "prefix-name": ("then", "static-nat", "prefix-name", reference),
                "source-address-name": ("match", "source-address-name", reference),
                "destination-address-name": ("match", "destination-address-name", reference),
            }
            return self.source_path_is_effective(base + tails[field])
        if field.startswith("from-") or field.startswith("to-"):
            direction, kind = field.split("-", 1)
            return self.source_path_is_effective(base + (direction, kind, reference))
        return True

    def apbr_reference_is_effective(self, source_type, name, field, reference):
        base = ("security", "advance-policy-based-routing", source_type, name)
        return self.source_path_is_effective(base + (field, reference))

    def remote_access_reference_is_effective(self, name, field, reference):
        return self.source_path_is_effective(("security", "remote-access", "profile", name, field, reference))

    def _explicit_effective(self, path):
        if not self.effective_lookup or not getattr(self.effective_lookup, "has_source", False):
            return True
        return self.effective_lookup.explicit_object_is_effective(self.scope, path)

    def _lookup(self, collection, reference, path):
        if not reference:
            return None
        item = collection.get(reference)
        if item and self._object_is_effective(item) and self._explicit_effective(path):
            return item
        return True if self._effective(path) else None

    def resolve_firewall_filter(self, reference: str, family: Optional[str] = None):
        filt = self.context.firewall_filters.get(reference)
        if filt is None or (family and filt.family.lower() != family.lower()):
            if filt is not None:
                return None
        families = (family,) if family else (filt.family,) if filt else ("inet", "inet6", "ethernet-switching")
        paths = tuple(("firewall", "family", kind, "filter", reference) for kind in families)
        if filt and self._object_is_effective(filt) and any(self._explicit_effective(path) for path in paths):
            return filt
        return True if any(self._effective(path) for path in paths) else None

    @staticmethod
    def _object_is_effective(obj) -> bool:
        """Reject an object only when its recorded candidates are all non-effective."""
        if getattr(obj, "disabled", None) is True or getattr(obj, "source_attributes", {}).get("disabled"):
            return False
        candidates = [c for history in (
            getattr(obj, "field_candidate_history", {}),
            getattr(obj, "member_candidate_history", {}),
        ) for values in history.values() for c in values]
        return not candidates or any(is_effective_candidate(c) for c in candidates)

    def resolve_named_reference(self, reference: str, collection: dict, path=()) -> Optional[str]:
        """Resolve a typed source-profile reference without inventing a target object."""
        paths = (path,) if path and isinstance(path[0], str) else path
        if (reference in collection and self._object_is_effective(collection[reference])
                and any(self._explicit_effective(candidate) for candidate in paths)):
            return f"{self.context.name}__{reference}" if self.context.name != "root" else reference
        if any(self._effective(candidate) for candidate in paths):
            return f"{self.context.name}__{reference}" if self.context.name != "root" else reference
        return None

    def resolve_source_profile(self, profile_type: str, reference: str) -> Optional[str]:
        profiles = {
            "idp-policy": (self.context.idp_policies, ("security", "idp", "idp-policy", reference)),
            "utm-policy": (self.context.utm_policies, ("security", "utm", "utm-policy", reference)),
            "ssl-proxy-profile": (self.context.ssl_proxy_profiles, (
                ("services", "ssl", "proxy", "profile", reference),
                ("services", "ssl", "profile", reference),
                ("services", "ssl-proxy", "profile", reference),
            )),
            "security-intelligence": (self.context.security_intelligence_profiles,
                                      ("security", "intelligence", "profile", reference)),
        }
        collection, path = profiles.get(profile_type, ({}, ()))
        return self.resolve_named_reference(reference, collection, path)

    def resolve_reth_cluster(self, interface_name: str) -> Dict[str, Optional[str]]:
        """Resolve physical interface -> reth -> redundancy group without guessing."""
        physical = self.context.interfaces.get(interface_name)
        reth_name = physical.redundant_parent if physical else None
        reth = self.context.interfaces.get(reth_name) if reth_name else None
        return {
            "physical_interface": interface_name,
            "reth_interface": reth_name,
            "redundancy_group": reth.redundancy_group if reth else None,
        }
