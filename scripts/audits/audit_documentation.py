"""Audit tracked Markdown filenames and local link targets without importing the app."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
FENCE = re.compile(r"^\s*(\x60{3,}|~{3,})")
INLINE = re.compile(r"""!?\[[^\]\n]+\]\(\s*(<[^>\n]+>|[^\s)\n]+)(?:\s+["'][^\n]*?["'])?\s*\)""")
REFERENCE = re.compile(r"^\s{0,3}\[[^\]\n]+\]:\s*(<[^>\n]+>|\S+)")
NAME = re.compile(r"^[a-z][a-z0-9_]*\.md$")


def local_targets(content: str):
    """Yield ordinary inline/reference link destinations; ignore fenced code."""
    fence = None
    for number, line in enumerate(content.splitlines(), 1):
        marker = FENCE.match(line)
        if marker:
            token = marker.group(1)
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence):
                fence = None
            continue
        if fence is not None:
            continue
        reference = REFERENCE.match(line)
        matches = list(INLINE.finditer(line))
        if reference:
            matches.append(reference)
        for match in matches:
            target = match.group(1).removeprefix("<").removesuffix(">")
            try:
                parsed = urlsplit(target)
            except ValueError:
                continue
            if not parsed.scheme and not parsed.netloc and parsed.path:
                yield number, unquote(parsed.path)


def audit(root: Path, files: list[str]) -> tuple[int, list[str]]:
    """Validate local paths against tracked files and directories."""
    root = root.resolve()
    tracked = {Path(name).as_posix() for name in files}
    directories = {parent.as_posix() for name in tracked for parent in Path(name).parents}
    markdown = sorted(name for name in tracked if name.lower().endswith(".md"))
    errors = []
    links = 0
    for name in markdown:
        path = root / name
        if name.startswith("docs/"):
            if path.name != "README.md" and not NAME.fullmatch(path.name):
                errors.append(f"{name}: expected snake_case.md or README.md")
            for part in Path(name).parts[1:-1]:
                if not re.fullmatch(r"[a-z][a-z0-9_]*", part):
                    errors.append(f"{name}: nonstandard directory {part}")
        if not path.is_file():
            errors.append(f"{name}: tracked Markdown file missing")
            continue
        for number, target in local_targets(path.read_text(encoding="utf-8-sig")):
            links += 1
            candidate = root / target.lstrip("/") if target.startswith("/") else path.parent / target
            try:
                relative = candidate.resolve().relative_to(root).as_posix()
            except ValueError:
                errors.append(f"{name}:{number}: link escapes repository: {target}")
                continue
            if relative not in tracked and relative not in directories:
                errors.append(f"{name}:{number}: missing local target: {target}")
            elif not candidate.exists():
                errors.append(f"{name}:{number}: missing working-tree target: {target}")
    return links, errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        result = subprocess.run(
            ["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        parser.error(f"cannot list tracked repository files: {exc}")
    files = [name for name in result.stdout.decode("utf-8").split("\0") if name]
    links, errors = audit(root, files)
    count = sum(name.lower().endswith(".md") for name in files)
    for error in errors:
        print(error)
    print(f"Checked {count} Markdown files and {links} local link targets; {len(errors)} issue(s).")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
