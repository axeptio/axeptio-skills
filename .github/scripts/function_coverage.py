#!/usr/bin/env python3
"""Function coverage from a coverage.py JSON report.

coverage.py reports lines and branches, not functions. A function counts as
covered when at least one statement of its body ran. Lambdas are
skipped: coverage.py records statement lines only. Fails below --fail-under.
Usage: function_coverage.py coverage.json --fail-under 80
"""
import argparse
import ast
import json
import pathlib
import sys


def functions(path):
    tree = ast.parse(pathlib.Path(path).read_text())
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node.lineno, {n.lineno for b in node.body for n in ast.walk(b) if isinstance(n, ast.stmt)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("--fail-under", type=float, default=80.0)
    a = ap.parse_args(argv)
    data = json.loads(pathlib.Path(a.report).read_text())
    total = hit = 0
    for path, info in sorted(data["files"].items()):
        ran = set(info["executed_lines"])
        missed = []
        for start, lines in functions(path):
            total += 1
            if lines & ran:
                hit += 1
            else:
                missed.append(start)
        if missed:
            print(f"{path}: uncovered functions at lines {missed}")
    pct = 100.0 * hit / total if total else 100.0
    print(f"functions: {hit}/{total} = {pct:.1f}% (minimum {a.fail_under}%)")
    return 0 if pct >= a.fail_under else 1


if __name__ == "__main__":
    sys.exit(main())
