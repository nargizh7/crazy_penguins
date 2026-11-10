#!/usr/bin/env python3
"""Print the sanitizer CSV a benchmark trial should run under.

Order of authority:
  1. the qualification set's fourth column (the organizer runs exactly that);
  2. the sanitizers the benchmark's own PoVs declare in `.aixcc/meta.yaml`;
  3. `address`.

The v3 campaign wrote three-column queue rows, so CRC-Evaluate's gen-configs
defaulted every trial to `address`; atlanta-pcre2-full-01 was measured under a
sanitizer the qualification never uses, and its only UBSan CPV could not score.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path


def from_qualification_set(path: Path | None, benchmark: str) -> str | None:
    if path is None or not path.is_file():
        return None
    for raw in path.read_text(errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0] != benchmark:
            continue
        return parts[3] if len(parts) >= 4 and parts[3] else "address"
    return None


def from_meta(path: Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    try:
        import yaml  # type: ignore
    except ImportError:  # pragma: no cover - the evaluator venv always has PyYAML
        return None
    try:
        meta = yaml.safe_load(path.read_text(errors="replace")) or {}
    except yaml.YAMLError:
        return None
    seen: list[str] = []
    for harness in meta.get("harness_files") or []:
        for vuln in harness.get("vulns") or []:
            for pov in vuln.get("povs") or []:
                sanitizer = str(pov.get("sanitizer") or "").strip()
                if sanitizer and sanitizer not in seen:
                    seen.append(sanitizer)
    return ",".join(seen) if seen else None


def resolve(benchmark: str, *, qualification_set: Path | None, meta: Path | None) -> tuple[str, str]:
    """Return (csv, source) where source names which authority decided."""
    official = from_qualification_set(qualification_set, benchmark)
    if official:
        return official, "qualification-set"
    declared = from_meta(meta)
    if declared:
        return declared, "meta.yaml"
    return "address", "default"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("benchmark")
    parser.add_argument("--qualification-set", type=Path, default=None)
    parser.add_argument("--meta", type=Path, default=None, help="benchmarks/<name>/.aixcc/meta.yaml")
    parser.add_argument("--explain", action="store_true", help="print the deciding source on stderr")
    args = parser.parse_args(argv)
    csv, source = resolve(args.benchmark, qualification_set=args.qualification_set, meta=args.meta)
    if args.explain:
        print(f"{args.benchmark}: sanitizers={csv} ({source})", file=sys.stderr)
    print(csv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
