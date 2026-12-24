"""Excel profile contract checks shared by vendor and web tests."""


def comparable_review_rows(rows, evidence):
    """Verify the profile-specific inventory pointer before comparing findings."""
    headers, *details = rows
    index = headers.index("Source Evidence")
    assert all(row[index] == evidence for row in details)
    return [headers, *(row[:index] + row[index + 1:] for row in details)]
