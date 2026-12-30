"""Pagination and detail-retrieval helpers for Cisco FMC REST endpoints."""

from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from .endpoints import detail_fields_for, is_singleton_endpoint
from .scope import is_valid_resource_id

_INVALID_NEXT = object()


def build_query_path(path, *, offset=None, limit=None, expanded=None):
    """Append offset, limit, or expanded query parameters without clobbering existing params."""
    parsed = urlparse(path)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    if offset is not None and "offset" not in params:
        params["offset"] = str(int(offset))
    if limit is not None and "limit" not in params:
        params["limit"] = str(int(limit))
    if expanded is not None and "expanded" not in params:
        params["expanded"] = "true" if expanded else "false"
    return urlunparse(parsed._replace(query=urlencode(params)))


def needs_detail(path, item, detail_fields=None):
    """Return True if a list item lacks required fields and has a valid ID for detail fetch."""
    fields = detail_fields_for(path, detail_fields=detail_fields)
    return bool(fields) and is_valid_resource_id(item.get("id")) and any(
        not any(key in item for key in alternatives) for alternatives in fields
    )


def detail_is_complete(path, item, detail_fields=None):
    """Return True if a detail response contains all required field alternatives."""
    fields = detail_fields_for(path, detail_fields=detail_fields)
    return isinstance(item, dict) and all(any(key in item for key in alternatives) for alternatives in fields)


def _extract_next_url(next_value):
    """Extract the next-page URL from supported FMC paging.next structures."""
    if next_value is None:
        return None
    if isinstance(next_value, str):
        return next_value.strip() or _INVALID_NEXT
    if isinstance(next_value, dict):
        href = next_value.get("href")
        return href.strip() if isinstance(href, str) and href.strip() else _INVALID_NEXT
    if isinstance(next_value, list):
        if not next_value:
            return None
        first = next_value[0]
        if isinstance(first, str) and first.strip():
            return first.strip()
        if isinstance(first, dict) and isinstance(first.get("href"), str) and first["href"].strip():
            return first["href"].strip()
        return _INVALID_NEXT
    return _INVALID_NEXT


def _resolve_detail_url(base, list_url, item):
    """Resolve a same-origin detail URL, preferring item.links.self for aggregate endpoints."""
    links = item.get("links")
    if isinstance(links, dict):
        self_link = links.get("self")
        if isinstance(self_link, str) and self_link.strip():
            parsed_self = urlparse(self_link.strip())
            base_netloc = urlparse(base).netloc
            if (not parsed_self.scheme or parsed_self.scheme == "https") and (
                not parsed_self.netloc or parsed_self.netloc == base_netloc
            ):
                return urljoin(base, self_link.strip())
    parsed = urlparse(list_url)
    return urljoin(base, parsed.path.rstrip("/") + "/" + item["id"] + ("?" + parsed.query if parsed.query else ""))


def _classify_exception(exc):
    """Map transport/parsing exceptions to explicit completeness reason codes."""
    response = getattr(exc, "response", None)
    status_code = getattr(response, "status_code", None)
    if status_code == 403:
        return "PERMISSION_DENIED"
    if status_code in (404, 405, 501):
        return "UNSUPPORTED_ENDPOINT"
    if status_code == 429:
        return "RATE_LIMITED"
    name = type(exc).__name__.lower()
    if "timeout" in name:
        return "TIMEOUT"
    if "http" in name or response is not None:
        return "HTTP_API_ERROR"
    if "json" in name or "decode" in name:
        return "MALFORMED_RESPONSE"
    return "API_ERROR"


def collect_pages(get_fn, session, base, path, detail_fields=None, endpoint_contracts=None, cache=None):
    """Collect all pages (and missing detail records) for an FMC endpoint."""
    url = urljoin(base + "/", path)
    endpoint_key = urlparse(path).path.rstrip("/").rsplit("/", 1)[-1]
    items = []
    visited = set()
    expected_total = None
    detail_failed = False
    byte_count = 0
    for _ in range(100):
        if url in visited:
            return items, False, "PAGINATION_LOOP"
        visited.add(url)
        try:
            response = get_fn(session, base, url)
            byte_count += len(response.content)
            if byte_count > 50_000_000:
                return items, False, "RESPONSE_BUDGET"
            if len(response.content) > 10_000_000:
                return items, False, "MALFORMED_RESPONSE"
            data = response.json()
            if not isinstance(data, dict):
                return items, False, "MALFORMED_RESPONSE"
            page = data.get("items")
            if not isinstance(page, list):
                # FMC DHCP server and relay settings are singleton resources.
                singleton = is_singleton_endpoint(path, endpoint_contracts=endpoint_contracts)
                if "items" not in data and singleton and data:
                    return [data], True, None
                return items, False, "MALFORMED_RESPONSE"
            for item in page:
                if not isinstance(item, dict):
                    return items, False, "MALFORMED_RESPONSE"
                items.append(item)
                if needs_detail(path, item, detail_fields=detail_fields):
                    cache_key = (endpoint_key, item["id"])
                    if cache is not None and cache_key in cache:
                        items[-1] = cache[cache_key]
                        continue
                    detail_url = _resolve_detail_url(base, url, item)
                    try:
                        detail = get_fn(session, base, detail_url)
                        detail_data = detail.json()
                        if len(detail.content) <= 10_000_000 and detail_is_complete(path, detail_data, detail_fields=detail_fields):
                            items[-1] = detail_data
                            if cache is not None:
                                cache[cache_key] = detail_data
                        else:
                            detail_failed = True
                    except Exception:
                        detail_failed = True
            paging = data.get("paging")
            if not isinstance(paging, dict):
                return items, False, "MALFORMED_RESPONSE"
            next_url = _extract_next_url(paging.get("next"))
            if next_url is _INVALID_NEXT:
                return items, False, "INCOMPLETE_PAGINATION"
            total = paging.get("total")
            if total is None and next_url is None and isinstance(paging.get("count"), int) and not isinstance(paging.get("count"), bool):
                total = paging.get("count")
            if isinstance(total, bool) or not isinstance(total, int) or total < 0:
                return items, False, "INCOMPLETE_PAGINATION"
            if expected_total is None:
                expected_total = total
            elif total != expected_total:
                return items, False, "INCOMPLETE_PAGINATION"
            if next_url is None:
                ids = [item.get("id") for item in items if item.get("id") is not None]
                duplicates = len(ids) != len(set(ids))
                complete = len(items) == expected_total and not duplicates and not detail_failed
                reason = (
                    "DUPLICATE_RECORDS" if duplicates else
                    "INCOMPLETE_PAGINATION" if len(items) != expected_total else
                    "DETAIL_UNAVAILABLE" if detail_failed else None
                )
                return items, complete, reason
            parsed = urlparse(next_url)
            if (parsed.scheme and parsed.scheme != "https") or (parsed.netloc and parsed.netloc != urlparse(base).netloc):
                return items, False, "MALFORMED_RESPONSE"
            url = urljoin(base, next_url)
        except Exception as exc:
            return items, False, _classify_exception(exc)
    return items, False, "PAGINATION_LIMIT"
