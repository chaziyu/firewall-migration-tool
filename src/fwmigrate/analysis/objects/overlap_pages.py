"""Count by interval ranks. Only expand pairs for requested rows."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict


from .overlaps import _relation


def _counts(rows):
    # Later intervals start no earlier. An end <= our end implies containment
    # (or equality). Larger ends overlap only if their start is in our range.
    ends = sorted({row["_interval"][2] for row in rows})
    starts = [row["_interval"][1] for row in rows]
    tree = [0] * (len(ends) + 1)
    same = Counter()
    for i in reversed(range(len(rows))):
        row = rows[i]
        _, start, end = row["_interval"]
        rank = bisect_left(ends, end) + 1
        j = rank
        contained = 0
        while j:
            contained += tree[j]
            j -= j & -j
        while rank < len(tree):
            tree[rank] += 1
            rank += rank & -rank
        equal = same[start, end]
        same[start, end] += 1
        yield row["object_id"], (equal, contained - equal, bisect_right(starts, end) - i - 1 - contained)


KINDS = ("equal", "contains", "partial_overlap")


class OverlapPages:
    def __init__(self, rows, matches):
        buckets = defaultdict(list)
        for row in rows:
            if row["_interval"]:
                buckets[row["scope_id"], row["_interval"][0]].append(row)
        self.summary = Counter(dict.fromkeys(KINDS, 0))
        self.blocks = []
        for key in sorted(buckets):
            group = sorted(buckets[key], key=lambda r: (r["_interval"][1], -r["_interval"][2], r["object_id"]))
            # Subtract nonmatching pairs so a search can match either endpoint.
            missed = {r["object_id"] for r in group if not matches(r)}
            omit = dict(_counts([r for r in group if r["object_id"] in missed])) if missed else {}
            totals = dict(_counts(group))
            for i, row in enumerate(group):
                oid = row["object_id"]
                counts = {k: x - y for k, x, y in zip(KINDS, totals[oid], omit.get(oid, (0, 0, 0)))}
                if any(counts.values()):
                    self.summary.update(counts)
                    self.blocks.append((row, counts, group, i, missed))

    def page(self, relation, parent, offset, limit, descending=False, flatten=False, exclude_parent=""):
        kinds = ("equal", "partial_overlap") if relation == "review" else (relation,) if relation else KINDS
        grouped = relation == "contains" and not parent and not flatten
        total = 0
        results = []
        for row, counts, group, i, missed in reversed(self.blocks) if descending else self.blocks:
            oid = row["object_id"]
            if oid == exclude_parent or (parent and parent != oid):
                continue
            n = sum(counts.get(k, 0) for k in kinds)
            if not n:
                continue
            skip = max(0, offset - total)
            total += 1 if grouped else n
            if total <= offset or len(results) >= limit:
                continue
            if grouped:
                results.append(dict(left_object_id=oid, relation="contains", count=n))
                continue
            family, start, end = row["_interval"]
            for j in range(i + 1, len(group)):
                other = group[j]
                _, lo, hi = other["_interval"]
                if lo > end:
                    break
                right = other["object_id"]
                if oid in missed and right in missed:
                    continue
                kind = _relation(start, end, lo, hi)
                if kind not in kinds:
                    continue
                if skip:
                    skip -= 1
                    continue
                results.append(
                    dict(
                        left_object_id=oid,
                        right_object_id=right,
                        relation=kind,
                        left_name=row["name"],
                        right_name=other["name"],
                        scope_id=row["scope_id"],
                        family=family,
                    )
                )
                if len(results) == limit:
                    break
        return results, total
