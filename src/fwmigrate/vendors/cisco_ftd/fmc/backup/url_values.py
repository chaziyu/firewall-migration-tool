"""Conservative URL literal preservation for archived FMC configuration."""
import re

_URL = re.compile(
    r"(?:https?://)?(?:\*\.)?(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+(?:/[A-Za-z0-9_./-]*)?"
)


def archived_url_literal(value):
    """Keep the source spelling. A leading wildcard has unverified matching semantics."""
    if isinstance(value, str) and len(value) <= 1024 and _URL.fullmatch(value):
        return value
    return None
