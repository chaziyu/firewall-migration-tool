"""Select a page without retaining a second, filtered copy of an inventory."""
from collections.abc import Callable, Sequence
from typing import Any


def select_page(rows: Sequence, offset: int, limit: int,
                predicate: Callable[[Any], bool] | None = None):
    if predicate is None:
        return list(rows[offset:offset + limit]), len(rows)
    page = []
    total = 0
    for row in rows:
        if not predicate(row):
            continue
        if total >= offset and len(page) < limit:
            page.append(row)
        total += 1
    return page, total
