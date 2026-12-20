"""Read-only lookup of local and inherited effective Junos paths."""


def context_local_path(context, path):
    """Strip only the owning scope prefix; reject paths owned by another scope."""
    path = tuple(str(part) for part in path)
    prefix = (("logical-systems", context.removeprefix("logical-system "))
              if context.startswith("logical-system ") else
              ("tenants", context.removeprefix("tenant "))
              if context.startswith("tenant ") else ())
    if path[:1] in (("logical-systems",), ("tenants",)):
        if path[:2] != prefix:
            return None
        return path[2:]
    return path


class EffectiveJunosLookup:
    def __init__(self, statements=()):
        self._inherited = {}
        self._local = {}
        self._inherited_prefixes = {}
        self._local_prefixes = {}
        self._inactive = {}
        self.has_source = False
        for item in statements:
            self.has_source = True
            if item.get("origin") == "activation":
                context = item.get("context", "root")
                path = context_local_path(context, item.get("target_path") or ())
                if path is not None:
                    self._inactive.setdefault(context, set()).add(path)
            if item.get("status") != "EFFECTIVE":
                continue
            context = item.get("context", "root")
            path = context_local_path(context, item.get("target_path") or ())
            if path:
                is_inherited = item.get("origin") == "inherited-group"
                index = self._inherited if is_inherited else self._local
                prefixes = self._inherited_prefixes if is_inherited else self._local_prefixes
                index.setdefault(context, set()).add(path)
                p_bucket = prefixes.setdefault(context, set())
                for end in range(1, len(path) + 1):
                    p_bucket.add(path[:end])
                # A terminal Junos list supplies a separate reference for each member.
                if path[-1] == "]" and "[" in path:
                    start = path.index("[")
                    if "[" not in path[start + 1:] and "]" not in path[:-1]:
                        p_bucket.update(path[:start] + (member,) for member in path[start + 1:-1])

    @staticmethod
    def _contains(prefix_set, *targets):
        if not prefix_set:
            return False
        return any(tuple(target) in prefix_set for target in targets)

    def contains(self, context, *paths):
        """Keep inherited-only semantics for existing callers."""
        return self._contains(self._inherited_prefixes.get(context), *paths)

    def contains_effective_path(self, context, *paths):
        inh = self._inherited_prefixes.get(context)
        loc = self._local_prefixes.get(context)
        for path in paths:
            tp = tuple(path)
            if ((inh and tp in inh) or (loc and tp in loc)) and not self.hierarchy_is_inactive(context, tp):
                return True
        return False

    def path_is_effective(self, context, path):
        """Check one exact local or inherited source hierarchy path."""
        return self.contains_effective_path(context, path)

    def hierarchy_is_inactive(self, context, *paths):
        inactive = self._inactive.get(context)
        if not inactive:
            return False
        for target in paths:
            tp = tuple(target)
            for end in range(len(tp) + 1):
                if tp[:end] in inactive:
                    return True
        return False

    def explicit_object_is_effective(self, context, path):
        path = tuple(path)
        return self._contains(self._local_prefixes.get(context), path) and not self.hierarchy_is_inactive(context, path)
