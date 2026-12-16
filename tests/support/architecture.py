"""Cached AST parsing and import scanning utilities for architecture tests."""

from __future__ import annotations

import ast
from functools import lru_cache
from importlib.util import resolve_name
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "fwmigrate"
SRC_PARENT = REPO_ROOT / "src"
SCRIPTS_ROOT = REPO_ROOT / "scripts"
TESTS_ROOT = REPO_ROOT / "tests"


@lru_cache(maxsize=None)
def parse_python_ast(path: Path) -> ast.AST:
    """Parse and cache the AST for an immutable Python source file."""
    resolved = path.resolve()
    return ast.parse(resolved.read_text(encoding="utf-8-sig"), filename=str(resolved))


def package_name_for(path: Path, root: Path = SRC_ROOT, base_package: str = "fwmigrate") -> str:
    """Return the dotted Python package name containing ``path`` relative to ``root``."""
    rel_parts = path.resolve().parent.relative_to(root.resolve()).parts
    parts = (base_package, *rel_parts) if base_package else rel_parts
    return ".".join(part for part in parts if part)


def imports_in_source(source: str, package: str, *, include_aliases: bool = True) -> set[str]:
    """Return imported module and optional alias paths found in ``source``."""
    return _extract_imports_from_tree(ast.parse(source), package, include_aliases=include_aliases)


def _extract_imports_from_tree(tree: ast.AST, package: str, *, include_aliases: bool) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                if not package:
                    continue
                try:
                    module = resolve_name("." * node.level + (node.module or ""), package)
                except ImportError:
                    continue
            else:
                module = node.module or ""
            if module:
                found.add(module)
                if include_aliases:
                    found.update(f"{module}.{alias.name}" for alias in node.names)
    return found


@lru_cache(maxsize=None)
def iter_imported_modules(
    path: Path,
    root: Path = SRC_ROOT,
    base_package: str = "fwmigrate",
    *,
    include_aliases: bool = True,
) -> frozenset[str]:
    """Return cached imported module identifiers for ``path``."""
    resolved = path.resolve()
    tree = parse_python_ast(resolved)
    package = package_name_for(resolved, root=root, base_package=base_package)
    return frozenset(_extract_imports_from_tree(tree, package, include_aliases=include_aliases))


def within_package(module: str, prefix: str) -> bool:
    """Return True when ``module`` equals ``prefix`` or sits underneath it."""
    return module == prefix or module.startswith(f"{prefix}.")
