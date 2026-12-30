"""Benchmark FortiGate native C++ extension stages using synthetic source only.

Measures tokenizer+parser (full Python AST and compact capsule AST), compact
retained native bytes, command evaluation, and Python/native parity checks.
Never reads or emits customer configurations.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import platform
import statistics
import sys
import sysconfig
import time
import tracemalloc
from pathlib import Path
from typing import Any

import psutil

from fwmigrate.vendors.fortigate import command_evaluator
from fwmigrate.vendors.fortigate.compact_ast import CompactFortiGateTree
from fwmigrate.vendors.fortigate.nodes import (
    CommandNode,
    CommentNode,
    ConfigNode,
    EditNode,
    FortiGateConfigTree,
    UnknownCommandNode,
)
from fwmigrate.vendors.fortigate.parser import FortiGateParser, ParserError
from fwmigrate.vendors.fortigate.tokenizer import FortiGateTokenizer, TokenizerError
from fwmigrate.vendors.fortigate import _fortigate_native as fg_native


def _build_synthetic_source(shape: str, count: int) -> str:
    if shape == "mixed-scale":
        lines = ["config vdom"]
        for domain in range(2):
            lines.append(f"edit v{domain}")
            lines.append("config firewall address")
            for idx in range(count):
                lines.extend([
                    f"edit a{idx}",
                    f"set subnet 10.{domain}.{idx // 256 % 256}.{idx % 256} 255.255.255.255",
                    f'set comment "synthetic quoted comment {idx}"',
                    "next",
                ])
            lines.extend(["end", "config firewall service custom"])
            for idx in range(count):
                lines.extend([f"edit s{idx}", "set tcp-portrange 443", "next"])
            lines.extend(["end", "config firewall policy"])
            for idx in range(count):
                lines.extend([
                    f"edit {idx + 1}",
                    f"set srcaddr a{idx}",
                    f"set service s{idx}",
                    "set action accept",
                    "next",
                ])
            lines.extend(["end", "next"])
        lines.append("end")
        return "\n".join(lines)
    if shape == "multi-vdom":
        lines = ["config vdom"]
        for domain in range(3):
            lines.append(f"edit v{domain}")
            lines.append("config firewall address")
            for idx in range(count):
                lines.extend([
                    f"edit addr-{idx}",
                    f"set subnet 10.{domain}.{idx // 256 % 256}.{idx % 256} 255.255.255.255",
                    "next",
                ])
            lines.extend(["end", "next"])
        lines.append("end")
        return "\n".join(lines)
    if shape == "quoted-long":
        lines = ["config firewall address"]
        for idx in range(count):
            long_comment = " ".join(f"word{k}" for k in range(12))
            lines.extend([
                f'edit "addr {idx}"',
                f'set comment "prefix {long_comment} \\"quoted\\" {idx}"',
                "set subnet 192.0.2.1 255.255.255.255",
                "unset allow-routing",
                "next",
            ])
        lines.append("end")
        return "\n".join(lines)
    raise ValueError(f"Unsupported shape: {shape}")


def _stats(samples_ms: list[float]) -> dict[str, float]:
    return {
        "median_ms": round(statistics.median(samples_ms), 4),
        "mean_ms": round(statistics.fmean(samples_ms), 4),
        "min_ms": round(min(samples_ms), 4),
        "max_ms": round(max(samples_ms), 4),
    }


def _build_eval_commands(count: int) -> list[CommandNode]:
    cmds: list[CommandNode] = []
    for idx in range(count):
        cmds.append(CommandNode("set", "name", [f"obj-{idx}"], idx * 5 + 1))
        cmds.append(CommandNode("set", "member", ["a", "b"], idx * 5 + 2))
        cmds.append(CommandNode("append", "member", ["c"], idx * 5 + 3))
        cmds.append(CommandNode("set", "priority", ["10"], idx * 5 + 4))
        cmds.append(CommandNode("unset", "comment", [], idx * 5 + 5))
    return cmds


def _run_parse_bench(text: str, *, warmups: int, samples: int) -> dict[str, Any]:
    proc = psutil.Process(os.getpid())
    full_args = (
        text,
        FortiGateConfigTree,
        ConfigNode,
        EditNode,
        CommandNode,
        UnknownCommandNode,
        CommentNode,
        TokenizerError,
        ParserError,
    )

    for _ in range(warmups):
        _ = fg_native.parse_fortigate_config(*full_args)
    full_ms: list[float] = []
    gc.collect()
    tracemalloc.start()
    for _ in range(samples):
        t0 = time.perf_counter()
        tree = fg_native.parse_fortigate_config(*full_args)
        t1 = time.perf_counter()
        full_ms.append((t1 - t0) * 1000.0)
        del tree
    _, full_peak_py = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    for _ in range(warmups):
        cap = fg_native.parse_fortigate_compact(text, TokenizerError, ParserError)
        fg_native.compact_release(cap)
    compact_ms: list[float] = []
    compact_bytes = 0
    gc.collect()
    tracemalloc.start()
    for _ in range(samples):
        t0 = time.perf_counter()
        cap = fg_native.parse_fortigate_compact(text, TokenizerError, ParserError)
        t1 = time.perf_counter()
        compact_ms.append((t1 - t0) * 1000.0)
        compact_bytes = int(fg_native.compact_memory_usage_bytes(cap))
        fg_native.compact_release(cap)
    _, compact_peak_py = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "source_bytes": len(text.encode("utf-8")),
        "parse_full": _stats(full_ms),
        "parse_full_peak_py_bytes": full_peak_py,
        "parse_compact": _stats(compact_ms),
        "parse_compact_peak_py_bytes": compact_peak_py,
        "compact_native_bytes": compact_bytes,
        "process_rss_bytes": proc.memory_info().rss,
    }


def _check_parity() -> dict[str, Any]:
    sample = "\n".join([
        "# top comment",
        "config global",
        "config system global",
        'set hostname "fw-01"',
        "end",
        "end",
        "config vdom",
        "edit root",
        "config firewall address",
        'edit "web server"',
        "set subnet 192.0.2.10 255.255.255.255",
        "append tag prod web",
        "unset comment",
        "next",
        "end",
        "end",
        "unknown_top arg1 arg2",
    ])
    py_tree = FortiGateParser(FortiGateTokenizer(sample)).parse()
    full_tree = fg_native.parse_fortigate_config(
        sample,
        FortiGateConfigTree,
        ConfigNode,
        EditNode,
        CommandNode,
        UnknownCommandNode,
        CommentNode,
        TokenizerError,
        ParserError,
    )
    cap = fg_native.parse_fortigate_compact(sample, TokenizerError, ParserError)
    compact_tree = CompactFortiGateTree(fg_native, cap)

    def _sig_cfg(cfg: Any) -> tuple[Any, ...]:
        return (
            cfg.name,
            cfg.start_line_number,
            cfg.end_line_number,
            [(c.operation if isinstance(c, CommandNode) else c.keyword, getattr(c, "key", None), tuple(c.values), c.line_number) for c in cfg.commands],
            [_sig_edit(e) for e in cfg.edits],
            [_sig_cfg(ch) for ch in cfg.children],
        )

    def _sig_edit(ed: Any) -> tuple[Any, ...]:
        return (
            ed.name,
            ed.start_line_number,
            ed.end_line_number,
            [(c.operation if isinstance(c, CommandNode) else c.keyword, getattr(c, "key", None), tuple(c.values), c.line_number) for c in ed.commands],
            [_sig_cfg(ch) for ch in ed.children],
        )

    def _sig_tree(tree: Any) -> tuple[Any, ...]:
        return (
            [_sig_cfg(c) for c in tree.configs],
            [(c.value, c.line_number) for c in tree.comments],
            [(u.keyword, tuple(u.values), u.line_number) for u in tree.unknown_commands],
        )

    sig_py = _sig_tree(py_tree)
    sig_full = _sig_tree(full_tree)
    sig_compact = _sig_tree(compact_tree)
    compact_has_unknown = bool(compact_tree.has_top_level_unknown_commands)
    compact_tree.release()

    cmds = _build_eval_commands(20)
    list_fields = {"member"}
    int_fields = {"priority"}
    int_list_fields: set[str] = set()
    scalar_fields = {"name", "comment"}
    declared_fields = ["name", "member", "priority", "comment"]
    native_eval = fg_native.evaluate_commands(
        cmds, CommandNode, list_fields, int_fields, int_list_fields, scalar_fields, declared_fields
    )
    from unittest.mock import patch

    with patch.object(command_evaluator, "_NATIVE_EVALUATE_COMMANDS", None):
        py_eval = command_evaluator.evaluate_commands(
            cmds,
            list_fields=list_fields,
            integer_fields=int_fields,
            integer_list_fields=int_list_fields,
            scalar_fields=scalar_fields,
            declared_fields=declared_fields,
        )
    eval_ok = (
        native_eval != NotImplemented
        and native_eval[0] == py_eval.values
        and native_eval[1] == py_eval.explicit_fields
        and native_eval[2] == py_eval.unset_fields
        and native_eval[3] == py_eval.untyped_values
    )

    return {
        "parser_py_vs_full_match": sig_py == sig_full,
        "parser_py_vs_compact_match": (
            sig_py[:2] == sig_compact[:2] and compact_has_unknown == bool(py_tree.unknown_commands)
        ),
        "compact_preserves_top_unknown_flag": compact_has_unknown,
        "evaluator_py_vs_native_match": eval_ok,
    }


def _run_eval_bench(count: int, *, warmups: int, samples: int) -> dict[str, Any]:
    cmds = _build_eval_commands(count)
    list_fields = {"member"}
    int_fields = {"priority"}
    int_list_fields: set[str] = set()
    scalar_fields = {"name", "comment"}
    declared_fields = ["name", "member", "priority", "comment"]

    for _ in range(warmups):
        _ = fg_native.evaluate_commands(
            cmds, CommandNode, list_fields, int_fields, int_list_fields, scalar_fields, declared_fields
        )
    ms: list[float] = []
    for _ in range(samples):
        t0 = time.perf_counter()
        res = fg_native.evaluate_commands(
            cmds, CommandNode, list_fields, int_fields, int_list_fields, scalar_fields, declared_fields
        )
        t1 = time.perf_counter()
        assert res != NotImplemented
        ms.append((t1 - t0) * 1000.0)
    return {"command_count": len(cmds), "evaluate_commands": _stats(ms)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--samples", type=int, default=7)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    from scripts.build.build_native_exts import _compiler_identity

    parity = _check_parity()
    workloads = {
        "mixed_scale_1000": _run_parse_bench(_build_synthetic_source("mixed-scale", 1000), warmups=args.warmups, samples=args.samples),
        "multi_vdom_2000": _run_parse_bench(_build_synthetic_source("multi-vdom", 2000), warmups=args.warmups, samples=args.samples),
        "quoted_long_1000": _run_parse_bench(_build_synthetic_source("quoted-long", 1000), warmups=args.warmups, samples=args.samples),
        "evaluate_commands_5000": _run_eval_bench(1000, warmups=args.warmups, samples=args.samples),
    }

    report = {
        "environment": {
            "python_version": sys.version,
            "os": platform.platform(),
            "arch": platform.machine(),
            "ext_suffix": sysconfig.get_config_var("EXT_SUFFIX"),
            "compiler": _compiler_identity(),
            "module_origin": str(Path(fg_native.__file__).resolve()),
        },
        "exports": sorted(name for name in dir(fg_native) if not name.startswith("__")),
        "parity": parity,
        "workloads": workloads,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote native benchmark report to {args.output}")
    return 0 if all(parity.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
