"""Read-only static backend inventory. No backend imports or third-party dependencies."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
NAME = re.compile(r"^[a-z_][a-z0-9_]*$")


def _complexity(node):
    """Approximate branch count; includes nested definitions conservatively."""
    score = 1
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler)):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
        elif isinstance(child, ast.comprehension):
            score += 1 + len(child.ifs)
        elif isinstance(child, ast.Match):
            score += max(0, len(child.cases) - 1)
    return score


def _imports(tree, module, package, known):
    result = set()
    parent = module if package else module.rpartition(".")[0]
    for node in ast.walk(tree):
        candidates = []
        if isinstance(node, ast.Import):
            candidates = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = parent.split(".")
                if node.level > len(parts):
                    continue
                base = ".".join(parts[: len(parts) - node.level + 1])
                if node.module:
                    base += "." + node.module
            else:
                base = node.module or ""
            candidates = [base] + [base + "." + alias.name for alias in node.names]
        for candidate in candidates:
            if candidate in known and candidate != module:
                result.add(candidate)
    return result


def _cycle_witnesses(graph):
    """Report DFS back-edge witnesses, not an exhaustive enumeration of cycles."""
    seen = set()
    active = {}
    path = []
    cycles = []
    for root in sorted(graph):
        if root in seen:
            continue
        stack = [(root, iter(sorted(graph[root])))]
        seen.add(root)
        active[root] = 0
        path.append(root)
        while stack:
            node, edges = stack[-1]
            target = next(edges, None)
            if target is None:
                stack.pop()
                active.pop(node)
                path.pop()
            elif target in active:
                cycles.append(path[active[target]:] + [target])
            elif target not in seen:
                seen.add(target)
                active[target] = len(path)
                path.append(target)
                stack.append((target, iter(sorted(graph[target]))))
    return cycles


def audit(root: Path) -> dict:
    source = root / "src" / "fwmigrate"
    if not source.is_dir():
        raise ValueError(f"Backend directory not found: {source}")
    files = sorted(source.rglob("*.py"))
    modules = {}
    for file in files:
        rel = file.relative_to(source)
        parts = rel.with_suffix("").parts
        module = ".".join(("fwmigrate", *(parts[:-1] if parts[-1] == "__init__" else parts)))
        modules[module] = file
    known = set(modules)
    graph = {module: set() for module in modules}
    counts = Counter()
    rows = []
    functions = []
    naming = []
    duplicates = defaultdict(list)
    errors = []
    for module, file in modules.items():
        rel = file.relative_to(source)
        path = rel.as_posix()
        counts[rel.parts[0] if len(rel.parts) > 1 else "(root)"] += 1
        content = file.read_text(encoding="utf-8-sig")
        loc = len(content.splitlines())
        rows.append({"path": path, "loc": loc, "package_depth": len(rel.parts) - 1})
        if any(not NAME.fullmatch(part) for part in (*rel.parts[:-1], file.stem)):
            naming.append({"path": path, "reason": "non-snake-case path"})
        if len(rel.parts) > 1 and file.stem.startswith(rel.parts[-2] + "_"):
            naming.append({"path": path, "reason": "repeated parent prefix"})
        try:
            tree = ast.parse(content, filename=path)
        except SyntaxError as exc:
            errors.append({"path": path, "line": exc.lineno, "error": exc.msg})
            continue
        graph[module] = _imports(tree, module, file.name == "__init__.py", known)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            length = node.end_lineno - node.lineno + 1
            item = {"path": path, "name": node.name, "line": node.lineno,
                    "loc": length, "complexity_estimate": _complexity(node)}
            functions.append(item)
            if length >= 12:
                body = ast.dump(ast.Module(body=node.body, type_ignores=[]), include_attributes=False)
                digest = hashlib.sha256(body.encode()).hexdigest()
                duplicates[digest].append({"path": path, "name": node.name, "line": node.lineno})
    def ranked(items, key):
        return sorted(items, key=lambda row: (-row[key], row["path"], row.get("line", 0)))

    return {
        "scope": "src/fwmigrate/*.py recursively (working tree)",
        "python_files": len(files),
        "package_markers": sum(file.name == "__init__.py" for file in files),
        "counts": dict(sorted(counts.items())),
        "physical_loc": sum(row["loc"] for row in rows),
        "modules_over_600_loc": ranked([row for row in rows if row["loc"] > 600], "loc"),
        "modules_over_800_loc": ranked([row for row in rows if row["loc"] > 800], "loc"),
        "packages_over_depth_5": [row for row in rows if row["package_depth"] > 5],
        "functions_over_100_loc": ranked([row for row in functions if row["loc"] > 100], "loc"),
        "functions_over_complexity_15": ranked([row for row in functions if row["complexity_estimate"] > 15], "complexity_estimate"),
        "naming_candidates": naming,
        "static_cycle_witnesses": _cycle_witnesses(graph),
        "exact_function_body_duplicates": [group for group in duplicates.values() if len(group) > 1],
        "parse_errors": errors,
    }


def _git(root: Path, *args: str) -> str | None:
    try:
        result = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=False)
    except OSError:
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    result = audit(args.root)
    result["commit_sha"] = _git(args.root, "rev-parse", "HEAD")
    status = _git(args.root, "status", "--porcelain")
    result["dirty_worktree"] = None if status is None else bool(status)
    output = json.dumps(result, indent=2) + "\n"
    if args.json_out:
        args.json_out.write_text(output, encoding="utf-8")
    else:
        print(output, end="")
    return 1 if result["parse_errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
