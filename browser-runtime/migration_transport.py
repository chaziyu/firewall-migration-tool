"""Browser-only migration envelope transport. The Flask planner remains authoritative."""
from secrets import token_hex
from sys import getsizeof

MIB = 1024 * 1024
MAX_RETAINED_BYTES = 128 * MIB
MAX_OBJECTS = 2_000_000
PAGE_ROWS = 2048
PAGE_BYTES = 4 * MIB
PAIR_NAMES = frozenset({
    "fortigate_to_palo_alto",
    "palo_alto_to_fortigate",
    "checkpoint_to_fortigate", "checkpoint_to_palo_alto",
})
REF = "_browser_ref"
PAGES = "_browser_pages"


def route_identity(path):
    if path == "/api/migrate":
        return "fortigate_to_palo_alto", "build"
    prefix = "/api/migration/"
    if not path.startswith(prefix):
        return None, None
    tail = path[len(prefix):]
    if tail == "design/generate":
        return "fortigate_to_palo_alto", "build"
    if tail in {"design/prepare", "design/approve", "bundle", "download", "command-preview"}:
        return "fortigate_to_palo_alto", tail
    pair, _, action = tail.partition("/")
    return (pair, action) if pair in PAIR_NAMES else (None, None)


def within_budget(value, limit=MAX_RETAINED_BYTES):
    """Bound retained Python object graphs, counting shared objects once."""
    seen = set()
    stack = [iter((value,))]
    total = 0
    sentinel = object()
    while stack:
        item = next(stack[-1], sentinel)
        if item is sentinel:
            stack.pop()
            continue
        ident = id(item)
        if ident in seen:
            continue
        seen.add(ident)
        total += getsizeof(item)
        if total > limit or len(seen) > MAX_OBJECTS:
            return False
        if isinstance(item, dict):
            stack.append(iter(item.values()))
            stack.append(iter(item.keys()))
        elif isinstance(item, (list, tuple)):
            stack.append(iter(item))
    return True


class RetainedMigration:
    """One approval and one generated artifact at most, within a single tab."""

    def __init__(self):
        self.approval = None
        self.artifact = None

    def clear(self):
        self.approval = self.artifact = None

    def retain(self, kind, pair, value):
        if not isinstance(value, dict) or not within_budget(value):
            raise OverflowError("Migration evidence exceeds the browser retention budget.")
        token = token_hex(16)
        setattr(self, kind, (pair, token, value))
        return {REF: token}

    def resolve(self, kind, pair, ref):
        entry = getattr(self, kind)
        if not entry or entry[0] != pair or not isinstance(ref, dict) or ref.get(REF) != entry[1]:
            raise LookupError("Local migration result expired. Prepare and generate it again.")
        return entry[2]

    def project_artifact(self, pair, artifact):
        reference = self.retain("artifact", pair, artifact)
        self.approval = None
        projection = {**reference}
        for key in ("artifact_id", "command_count", "command_sha256", "signature", "command_text", "files", "expires_at"):
            if key in artifact:
                projection[key] = artifact[key]
        pages = {}
        if isinstance(artifact.get("commands"), list):
            pages["commands"] = len(artifact["commands"])
            projection["commands"] = []
        report = artifact.get("report")
        if not isinstance(report, dict):
            raise ValueError("Migration artifact report is required")
        view = {key: report[key] for key in ("plan_status",) if key in report}
        if isinstance(report.get("items"), list):
            pages["items"] = len(report["items"])
            view["items"] = []
        coverage = report.get("coverage")
        if isinstance(coverage, dict):
            # The frontend consumes unplanned inventory, or records as a fallback.
            for field in ("unplanned", "records"):
                if isinstance(coverage.get(field), list):
                    pages[field] = len(coverage[field])
                    view["coverage"] = {field: []}
                    break
        projection["report"] = view
        return projection, pages

    def rows(self, token, field):
        entry = self.artifact
        if not entry or entry[1] != token:
            raise LookupError("Local migration result expired. Generate it again.")
        artifact = entry[2]
        if field == "commands":
            return artifact["commands"]
        if field == "items":
            return artifact["report"]["items"]
        if field in {"unplanned", "records"}:
            return artifact["report"]["coverage"][field]
        raise KeyError(field)


def _row_matches_search(row, needle):
    if isinstance(row, str):
        return needle in row.lower()
    if isinstance(row, dict):
        for key in ("source_name", "target_name", "name", "object_type", "reason", "status", "decision", "message", "command"):
            value = row.get(key)
            if isinstance(value, str) and needle in value.lower():
                return True
    return False


def _row_matches_status(row, target_status):
    if not isinstance(row, dict):
        return False
    for key in ("status", "plan_status", "decision"):
        value = row.get(key)
        if isinstance(value, str) and value.strip().lower() == target_status:
            return True
    return False


def install(app):
    """Install only on the browser's private Flask instance, before its first request."""
    from flask import has_request_context, request

    store = RetainedMigration()
    app.extensions["browser_migration_store"] = store
    original_response = app.json.response

    @app.before_request
    def restore_envelope():
        if request.method != "POST":
            return None
        if request.path == "/api/session/reset":
            store.clear()
            return None
        pair, action = route_identity(request.path.rstrip("/"))
        if not pair:
            return None
        if action in {"design/prepare", "design/approve"}:
            store.clear()
        if action == "build":
            store.artifact = None
            if request.path.rstrip("/") == "/api/migration/design/generate":
                store.approval = None
                return None
            kind = "approval"
            field = "decision_document" if request.path.rstrip("/") == "/api/migrate" else "approval"
        elif action not in {"design/prepare", "design/approve"}:
            kind, field = "artifact", "artifact"
        else:
            return None
        if not request.is_json:
            return None
        payload = request.get_json(silent=True)
        if isinstance(payload, dict):
            ref = payload.get(field)
            if isinstance(ref, dict) and REF in ref:
                try:
                    payload[field] = store.resolve(kind, pair, ref)
                except LookupError as exc:
                    return original_response({"success": False, "error": str(exc)}), 409
        return None

    @app.post("/api/migration/browser-artifact-page")
    def artifact_page():
        payload = request.get_json(silent=True) or {}
        try:
            offset = payload.get("offset")
            field = payload.get("field")
            limit = payload.get("limit")
            search = payload.get("search")
            status_filter = payload.get("status")
            if type(offset) is not int or offset < 0 or not isinstance(field, str):
                raise ValueError()
            if limit is not None and (type(limit) is not int or limit < 1):
                raise ValueError()
            rows = store.rows(payload.get("ref"), field)
            total_unfiltered = len(rows)
            from fwmigrate.source_reporting.pagination import select_page

            needle = search.strip().lower() if isinstance(search, str) else ""
            target_status = status_filter.strip().lower() if isinstance(status_filter, str) else ""
            if target_status == "all":
                target_status = ""
            predicate = (lambda row: (not needle or _row_matches_search(row, needle))
                         and (not target_status or _row_matches_status(row, target_status))) if needle or target_status else None
            max_count = PAGE_ROWS if limit is None else min(PAGE_ROWS, limit)
            selected, total = select_page(rows, offset, max_count, predicate)
            if total == 0 and offset == 0:
                return original_response({"success": True, "rows": [], "total": 0, "total_unfiltered": total_unfiltered})
            if offset >= total:
                raise ValueError()
            count = len(selected)
            while True:
                response = original_response({
                    "success": True,
                    "rows": selected[:count],
                    "total": total,
                    "total_unfiltered": total_unfiltered,
                })
                if response.calculate_content_length() <= PAGE_BYTES or count == 1:
                    return response
                count = max(1, count // 2)
        except LookupError as exc:
            return original_response({"success": False, "error": str(exc)}), 409
        except (KeyError, TypeError, ValueError, AttributeError):
            return original_response({"success": False, "error": "Invalid migration result page."}), 400

    def compact_response(*args, **kwargs):
        # Never change native routes, error payloads, or the underlying evidence.
        if not has_request_context():
            return original_response(*args, **kwargs)
        pair, action = route_identity(request.path.rstrip("/"))
        if request.method != "POST" or not pair or len(args) != 1 or kwargs:
            return original_response(*args, **kwargs)
        data = args[0]
        if not isinstance(data, dict) or data.get("success") is not True:
            return original_response(*args, **kwargs)
        try:
            if action == "design/approve":
                field = "decision_document" if pair == "fortigate_to_palo_alto" else "approval"
                if isinstance(data.get(field), dict):
                    return original_response({"success": True, field: store.retain("approval", pair, data[field])})
            elif action == "build" and isinstance(data.get("artifact"), dict):
                projection, pages = store.project_artifact(pair, data["artifact"])
                # Keep only the small status/count fields actually consumed by React.
                output = {key: data[key] for key in ("success", "artifact_id", "plan_status", "command_count", "command_sha256", "counts", "render_summary") if key in data}
                output["artifact"] = projection
                output[PAGES] = pages
                return original_response(output)
        except OverflowError as exc:
            store.clear()
            response = original_response({"success": False, "error": str(exc) + " Use the desktop application for this configuration."})
            response.status_code = 413
            return response
        return original_response(*args, **kwargs)

    app.json.response = compact_response
    return store
