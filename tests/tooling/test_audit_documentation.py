"""Fixtures for the lightweight documentation audit."""

from scripts.audits.audit_documentation import audit, local_targets


def test_local_links_and_reference_definitions(tmp_path):
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "README.md").write_text(
        "[Guide](guide.md#usage)\n[Directory](.)\n[External](https://example.com)\n"
        "[ref]: guide.md\n~~~text\n[Ignored](missing.md)\n~~~\n",
        encoding="utf-8",
    )
    (docs / "guide.md").write_text("# Guide\n", encoding="utf-8")
    assert audit(tmp_path, ["docs/README.md", "docs/guide.md"]) == (3, [])


def test_missing_target_and_nonstandard_name(tmp_path):
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "Bad Name.md").write_text("[Missing](missing.md)\n", encoding="utf-8")
    count, errors = audit(tmp_path, ["docs/Bad Name.md"])
    assert count == 1
    assert len(errors) == 2


def test_encoded_path_and_fence():
    content = "[File](Start%20Local.bat)\n" + chr(96) * 3 + "\n[x](bad.md)\n" + chr(96) * 3
    assert list(local_targets(content)) == [(1, "Start Local.bat")]
