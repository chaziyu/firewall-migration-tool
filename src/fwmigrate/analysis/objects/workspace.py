"""Read-only analysis over a compact projection of the address report."""

from collections import Counter
from functools import cached_property, lru_cache
from ipaddress import IPv4Address, IPv6Address

from .duplicates import find_potential_duplicates, static_interval
from .ip_index import IPIntervalIndex
from .overlap_pages import OverlapPages


class AddressWorkspace:
    def __init__(self, addresses, usage):
        self.usage = usage
        self.rows = {}
        for item in addresses:
            oid = item["object_id"]
            interval = static_interval(item)
            self.rows[oid] = dict(
                object_id=oid,
                name=item.get("name") or "",
                scope_id=item.get("scope_id") or item.get("vdom") or "<unscoped>",
                source_section=item.get("source_section"),
                address_kind=item.get("address_kind"),
                normalized_value=item.get("normalized_value") or item.get("value") or "",
                associated_interface=item.get("associated_interface"),
                _interval=interval,
            )
        self.scopes = sorted({r["scope_id"] for r in self.rows.values()})
        self.overlaps = lru_cache(maxsize=3)(self._overlaps)

    @cached_property
    def duplicates(self):
        return find_potential_duplicates(self.rows.values())

    def _select(self, scope, family):
        return [
            r
            for r in self.rows.values()
            if (not scope or r["scope_id"] == scope)
            and (not family or (r["_interval"] and str(r["_interval"][0]) == family))
        ]

    @cached_property
    def ip_index(self):
        rows = [row for row in self.rows.values() if row["_interval"]]
        return rows, IPIntervalIndex.build((i, row["normalized_value"]) for i, row in enumerate(rows))

    def _overlaps(self, scope, family, search, focus):
        if focus:
            row = self.rows.get(focus)
            if not row or not row["_interval"] or (scope and scope != row["scope_id"]):
                return OverlapPages([], lambda _: False)
            version, lo, hi = row["_interval"]
            if family and str(version) != family:
                return OverlapPages([], lambda _: False)
            address = IPv4Address if version == 4 else IPv6Address
            rows, index = self.ip_index
            hits = index.query_range(str(address(lo)), str(address(hi)))
            return OverlapPages(
                [rows[i] for i in hits if rows[i]["scope_id"] == row["scope_id"]],
                lambda r: self._match(r, search, focus),
            )
        return OverlapPages(self._select(scope, family), lambda r: self._match(r, search, focus))

    @staticmethod
    def _match(row, search, focus):
        return (not focus or row["object_id"] == focus) and (
            search in row["name"].casefold() or search in str(row["normalized_value"]).casefold()
        )

    def public(self, oid):
        row = self.rows[oid]
        return {**{k: v for k, v in row.items() if not k.startswith("_")},
                **self.usage.describe(oid, bool(row["_interval"]))}

    def query(self, mode, options, offset, limit, *, flatten=False):
        scope, family, search, focus, kind, parent, sort = (
            str(options.get(k) or "") for k in ("scope", "family", "search", "focus", "filter", "parent", "sort")
        )
        search = search.strip().casefold()
        desc = sort.startswith("-")
        rows = self._select(scope, family)
        excluded = sum(r["_interval"] is None for r in rows)
        coverage = dict(
            total=len(rows),
            excluded=excluded if mode != "usage" else 0,
            analyzed=len(rows) - excluded if mode != "usage" else len(rows),
            complete=self.usage.complete,
            uncertain=len(self.usage.uncertain),
            cycles=len(self.usage.cycles),
            limitation="Supported references only. Missing references do not establish safe deletion.",
        )
        stop = offset + limit
        if mode == "overlaps":
            index = self.overlaps(scope, family, search, focus)
            summary = dict(index.summary)
            if focus and kind in ("contained", "containing"):
                results, total = index.page(
                    "contains",
                    focus if kind == "contained" else "",
                    offset,
                    limit,
                    desc,
                    flatten=True,
                    exclude_parent=focus if kind == "containing" else "",
                )
            else:
                results, total = index.page(kind, parent, offset, limit, desc, flatten)
            for result in results:
                result["left"] = self.public(result["left_object_id"])
                if "right_object_id" in result:
                    result["right"] = self.public(result["right_object_id"])
            if focus:
                summary["contained"] = sum(
                    c["contains"] for row, c, *_ in index.blocks if row["object_id"] == focus
                )
                summary["containing"] = summary["contains"] - summary["contained"]
        elif mode == "duplicates":
            groups = [
                g
                for g in self.duplicates
                if (not scope or g["scope_id"] == scope)
                and (not family or str(g.get("family")) == family)
                and any(self._match(self.rows[oid], search, focus) for oid in g["object_ids"])
            ]
            names = sum(g["duplicate_kind"] == "duplicate_name" for g in groups)
            summary = dict(
                duplicate_names=names,
                equivalent_groups=len(groups) - names,
                affected_objects=len({oid for g in groups for oid in g["object_ids"]}),
            )
            groups = [g for g in groups if not kind or g["duplicate_kind"] == kind]
            groups.sort(
                key=lambda g: (
                    len(g["object_ids"])
                    if sort.lstrip("-") == "count"
                    else self.rows[g["object_ids"][0]]["name"].casefold(),
                    g["object_ids"][0],
                ),
                reverse=desc,
            )
            total = len(groups)
            results = [dict(g, members=[self.public(oid) for oid in g["object_ids"]]) for g in groups[offset:stop]]
        else:
            rows = [{**r, **self.usage.describe(r["object_id"], bool(r["_interval"]))}
                    for r in rows if self._match(r, search, focus)]
            summary = dict(Counter(r["usage_status"] for r in rows))
            rows = [r for r in rows if not kind or r["usage_status"] == kind]
            rows.sort(
                key=lambda r: (
                    r["direct_count"] if sort.lstrip("-") == "count" else r["name"].casefold(),
                    r["object_id"],
                ),
                reverse=desc,
            )
            total = len(rows)
            results = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows[offset:stop]]
            if focus and results:
                direct, indirect = self.usage.references(focus)
                start = max(0, int(options.get("reference_offset", 0)))
                results[0].update(
                    direct=direct[start : start + 50],
                    indirect=indirect[start : start + 50],
                    indirect_reference_occurrences=len(indirect),
                )
            if options.get("uncertain"):
                start = max(0, int(options.get("reference_offset", 0)))
                coverage["evidence"] = self.usage.uncertain[start : start + 50]
        pagination = dict(offset=offset, limit=limit, total=total, has_more=stop < total)
        return dict(
            summary=summary,
            coverage=coverage,
            results=results,
            scopes=self.scopes,
            pagination=pagination,
            **pagination,
        )
