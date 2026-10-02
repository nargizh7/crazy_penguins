"""crs-coverage: coverage report for a corpus.

Replays the corpus through the coverage-instrumented harness, merges the raw
llvm profile, and emits an llvm-cov summary + line report.
"""

from __future__ import annotations

import argparse
import json
import hashlib
import os
import subprocess
import sys
from pathlib import Path

from crs.src.limits import Budget, bounded_run

from .common import (corpus_dir, have, require_harness, resolve_build_dir, run,
                     seed_from_boot)

# The target's coverage build may be instrumented by a different LLVM than the
# runner's default tools, and the profraw format is version-locked. Probe these
# llvm-profdata/llvm-cov variants and use the first that can read the profile.
_LLVM_SUFFIXES = ["", "-18", "-19", "-17", "-20", "-16", "-15"]


def _pick_llvm(profraw: Path, scratch: Path, execute):
    """Return (llvm-profdata, llvm-cov) able to read this profraw, or (None, None)."""
    for suf in _LLVM_SUFFIXES:
        profdata_tool, cov_tool = f"llvm-profdata{suf}", f"llvm-cov{suf}"
        if not have(profdata_tool) or not have(cov_tool):
            continue
        r = execute([profdata_tool, "merge", "-sparse", str(profraw), "-o", str(scratch)], check=False)
        if r.returncode == 0:
            return profdata_tool, cov_tool
    return None, None


def _generate_native(harness: str, corpus: Path, *, build_dir, out_dir: Path, timeout: int) -> Path:
    budget = Budget(timeout)
    def execute(argv, check=True):
        result = bounded_run(argv, timeout=budget.remaining(timeout), env=dict(os.environ))
        if check and result.returncode:
            raise SystemExit(f"coverage command failed ({result.returncode}): {result.stderr}")
        return result
    bd = resolve_build_dir("coverage", build_dir)
    hb = require_harness(bd, harness)
    out_dir.mkdir(parents=True, exist_ok=True)

    profraw = out_dir / f"{harness}.profraw"
    profdata = out_dir / f"{harness}.profdata"

    profraw.unlink(missing_ok=True)
    profdata.unlink(missing_ok=True)
    # Replay the corpus (-runs=0 => no fuzzing, just execute provided inputs).
    result = bounded_run([hb, str(corpus), "-runs=0"], timeout=budget.remaining(timeout),
                         env={**os.environ, "LLVM_PROFILE_FILE": str(profraw)})
    if result.returncode:
        raise SystemExit(f"coverage replay failed: {result.stderr}")

    if not profraw.exists():
        raise SystemExit(f"no profile produced at {profraw} (is this a coverage build?)")

    profdata_tool, cov_tool = _pick_llvm(profraw, profdata, execute)
    if profdata_tool is None:
        raise SystemExit(
            "no compatible llvm-profdata found for this profile version; "
            "install the llvm-NN matching the coverage build's clang"
        )
    assert cov_tool is not None  # paired with profdata_tool by _pick_llvm

    execute([profdata_tool, "merge", "-sparse", str(profraw), "-o", str(profdata)])

    # Per-file + total numbers from JSON (robust vs. the wide, wrapping text table).
    files, totals = _cov_export(cov_tool, hb, profdata, execute=execute)
    # Annotate only PROJECT source the harness actually REACHED (covered > 0).
    # This is a reachability guard: a 0%-coverage file may be genuinely
    # unreachable from this harness, not a gap worth chasing — coverage can't
    # distinguish "not hit yet" from "can't be hit", so we don't surface it as a
    # target. Order by MISSED lines (count - covered) so the biggest reachable
    # gaps lead; fully-covered files sort to the bottom (missed = 0). (A full
    # `llvm-cov show` would also dump 0%-coverage files and system headers — noise.)
    gap_files = sorted(
        (f for f in files if f["covered"] > 0 and _is_project_src(f["name"])),
        key=lambda f: (f["count"] - f["covered"], -f["pct"]), reverse=True)

    full_report = execute([cov_tool, "report", str(hb), f"-instr-profile={profdata}"])

    # Annotate ALL reached project files (no cap) — biggest gap first.
    show_files = [f["name"] for f in gap_files]
    detail = execute([cov_tool, "show", str(hb), f"-instr-profile={profdata}",
                  "-format=text", "-use-color=0", *show_files]) \
        if show_files else None

    report_txt = out_dir / f"{harness}.coverage.txt"
    report_txt.write_text(
        (full_report.stdout or "")
        + "\n\n=== line annotations (reached project files, biggest gap first) ===\n"
        + (detail.stdout if detail else "(no reached project source)\n"))

    original = require_harness(resolve_build_dir("asan", None), harness)
    (out_dir / f"{harness}.coverage.json").write_text(json.dumps({
        "harness": harness, "build_id": hashlib.sha256(original.read_bytes()).hexdigest(),
        "files": files, "totals": totals, "status": "measured",
    }))
    _print_native_summary(harness, totals, gap_files)
    print(f"[crs-coverage] full report (summary + annotations) -> {report_txt}")
    return report_txt


# Coverage-mapping paths for the harness's own project live under /src; skip the
# toolchain/system headers that pad the report with `#define` noise.
_SYS_PREFIXES = ("/usr/", "/lib/", "/opt/", "/work/llvm", "/src/llvm-project")


def _is_project_src(path: str) -> bool:
    return bool(path) and not path.startswith(_SYS_PREFIXES)


def _cov_export(cov_tool: str, hb: Path, profdata: Path, *, timeout: int = 300, execute=None):
    """Return (per-file list, totals dict) via `llvm-cov export -summary-only`."""
    argv = [cov_tool, "export", str(hb), f"-instr-profile={profdata}"]
    r = execute(argv) if execute else run(argv, timeout=timeout)
    if r.returncode:
        raise SystemExit(f"llvm-cov export failed: {r.stderr}")
    try:
        data = json.loads(r.stdout or "{}")["data"][0]
    except (ValueError, KeyError, IndexError):
        raise SystemExit("llvm-cov returned missing or malformed coverage data")
    files = []
    for f in data.get("files", []):
        ln = (f.get("summary") or {}).get("lines") or {}
        files.append({"name": f.get("filename", ""),
                      "covered": ln.get("covered", 0), "count": ln.get("count", 0),
                      "pct": ln.get("percent", 0.0), "segments": f.get("segments", []),
                      "regions": f.get("regions", [])})
    return files, data.get("totals", {})


def _print_native_summary(harness: str, totals: dict, gap_files: list) -> None:
    ln = totals.get("lines", {}); rg = totals.get("regions", {}); fn = totals.get("functions", {})
    print(f"[crs-coverage] {harness}: lines {ln.get('percent', 0):.1f}% "
          f"({ln.get('covered', 0)}/{ln.get('count', 0)}), "
          f"regions {rg.get('percent', 0):.1f}%, functions {fn.get('percent', 0):.1f}%")
    print(f"[crs-coverage] {len(gap_files)} reached project file(s); biggest gaps "
          f"(reached, but most lines still missed):")
    for f in gap_files[:12]:
        rel = f["name"].split("/src/", 1)[-1]
        missed = f["count"] - f["covered"]
        print(f"    {rel:<46} {f['pct']:5.1f}%  ({missed} missed of {f['count']} lines)")
    print(f"[crs-coverage] full per-file table + line annotations for ALL "
          f"{len(gap_files)} reached file(s) in the report.")


def per_input_line_coverage(harness: str, inputs: list[Path], source_files: list[str], *,
                            build_dir=None, timeout: int = 60) -> dict[str, int]:
    """Covered lines in `source_files` for each input run alone (R-24 closest input).

    Bounded by `timeout` overall; inputs that crash or time out are skipped.
    """
    import tempfile
    budget = Budget(timeout)
    hb = require_harness(resolve_build_dir("coverage", build_dir), harness)
    wanted = [name.replace("\\", "/").lstrip("./") for name in source_files if name]
    scores: dict[str, int] = {}
    tools = (None, None)
    with tempfile.TemporaryDirectory(prefix="crs-closest-") as scratch:
        for index, path in enumerate(inputs):
            if budget.expired() or not wanted:
                break
            raw = Path(scratch) / f"{index}.profraw"
            data = Path(scratch) / f"{index}.profdata"
            try:
                run_result = bounded_run([hb, str(path)], timeout=max(1, budget.remaining(25)),
                                         env={**os.environ, "LLVM_PROFILE_FILE": str(raw)})
            except subprocess.TimeoutExpired:
                continue
            if run_result.returncode or not raw.exists():
                continue
            execute = lambda argv, check=True: bounded_run(argv, timeout=max(1, budget.remaining(60)))
            if tools[0] is None:
                tools = _pick_llvm(raw, data, execute)
                if tools[0] is None:
                    break
            try:
                if execute([tools[0], "merge", "-sparse", str(raw), "-o", str(data)]).returncode:
                    continue
                exported = execute([tools[1], "export", "-summary-only", str(hb), f"-instr-profile={data}"])
            except subprocess.TimeoutExpired:
                break
            try:
                files = json.loads(exported.stdout or "{}")["data"][0].get("files", [])
            except (ValueError, KeyError, IndexError):
                continue
            covered = 0
            for item in files:
                name = str(item.get("filename", ""))
                if any(name.endswith("/" + want) or name == want for want in wanted):
                    covered += int(((item.get("summary") or {}).get("lines") or {}).get("covered", 0))
            scores[str(path)] = covered
    return scores


def _matches_source(left: str, right: str) -> bool:
    left = left.replace("\\", "/").lstrip("./")
    right = right.replace("\\", "/").lstrip("./")
    return bool(left and right) and (left == right or left.endswith("/" + right)
                                    or right.endswith("/" + left))


def target_line_progress(files: list[dict], target_file: str,
                         target_line: int | None) -> dict:
    """Return compact reachability for one source target from llvm-cov export data.

    Coverage is steering evidence only. A covered region can mark a target as reached,
    but it never makes an input a PoV.
    """
    item = next((entry for entry in files
                 if _matches_source(str(entry.get("name", "")), target_file)), None)
    if item is None:
        return {"status": "unknown", "reached": None,
                "nearest_reached_line": None, "distance": None}
    if not isinstance(target_line, int) or target_line <= 0:
        reached = int(item.get("covered", 0)) > 0
        return {"status": "file-reached" if reached else "unreached", "reached": reached,
                "nearest_reached_line": None, "distance": None}

    ranges: list[tuple[int, int]] = []
    for region in item.get("regions", []):
        if not isinstance(region, list) or len(region) < 5:
            continue
        start, end, count = region[0], region[2], region[4]
        if isinstance(start, int) and isinstance(end, int) and isinstance(count, int) and count > 0:
            ranges.append((start, max(start, end)))
    # Some llvm-cov exports omit regions in summary-shaped fixtures. Segments still
    # provide conservative reached-line evidence.
    for segment in item.get("segments", []):
        if (isinstance(segment, list) and len(segment) >= 4 and
                isinstance(segment[0], int) and isinstance(segment[2], int) and
                segment[2] > 0 and bool(segment[3])):
            ranges.append((segment[0], segment[0]))
    if any(start <= target_line <= end for start, end in ranges):
        return {"status": "reached", "reached": True,
                "nearest_reached_line": target_line, "distance": 0}
    preceding = [min(end, target_line - 1) for start, end in ranges if start < target_line]
    nearest = max(preceding) if preceding else None
    return {"status": "approaching" if nearest is not None else "unreached",
            "reached": False, "nearest_reached_line": nearest,
            "distance": target_line - nearest if nearest is not None else None}


def per_input_target_coverage(harness: str, inputs: list[Path], target_file: str,
                              target_line: int | None, *, build_dir=None,
                              timeout: int = 60) -> dict[str, dict]:
    """Measure bounded per-input progress toward one exact source target."""
    import tempfile
    budget = Budget(timeout)
    hb = require_harness(resolve_build_dir("coverage", build_dir), harness)
    results: dict[str, dict] = {}
    tools = (None, None)
    with tempfile.TemporaryDirectory(prefix="crs-target-") as scratch:
        for index, path in enumerate(inputs):
            if budget.expired():
                break
            raw = Path(scratch) / f"{index}.profraw"
            data = Path(scratch) / f"{index}.profdata"
            try:
                run_result = bounded_run([hb, str(path)], timeout=max(1, budget.remaining(25)),
                    env={**os.environ, "LLVM_PROFILE_FILE": str(raw)})
            except subprocess.TimeoutExpired:
                continue
            if run_result.returncode or not raw.exists():
                continue
            execute = lambda argv: bounded_run(argv, timeout=max(1, budget.remaining(60)))
            if tools[0] is None:
                tools = _pick_llvm(raw, data, lambda argv, check=False: execute(argv))
                if tools[0] is None:
                    break
            try:
                if execute([tools[0], "merge", "-sparse", str(raw), "-o", str(data)]).returncode:
                    continue
                exported = execute([tools[1], "export", str(hb), f"-instr-profile={data}"])
            except subprocess.TimeoutExpired:
                break
            if exported.returncode:
                continue
            try:
                raw_files = json.loads(exported.stdout or "{}")["data"][0].get("files", [])
            except (ValueError, KeyError, IndexError):
                continue
            files = []
            for entry in raw_files:
                lines = (entry.get("summary") or {}).get("lines") or {}
                files.append({"name": entry.get("filename", ""),
                    "covered": int(lines.get("covered", 0)),
                    "regions": entry.get("regions", []), "segments": entry.get("segments", [])})
            progress = target_line_progress(files, target_file, target_line)
            progress["covered_lines_in_file"] = next((item["covered"] for item in files
                if _matches_source(str(item.get("name", "")), target_file)), 0)
            results[str(path)] = progress
    return results


def generate(harness: str, corpus: Path, *, build_dir=None,
             out_dir: Path = Path("/work/coverage-report"), timeout: int = 900) -> Path:
    """Run coverage over `corpus`; write report to out_dir; return its path."""
    return _generate_native(harness, corpus, build_dir=build_dir, out_dir=out_dir, timeout=timeout)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="crs-coverage", description="Generate an llvm-cov coverage report for a corpus.")
    ap.add_argument("--harness", default=os.environ.get("OSS_CRS_TARGET_HARNESS"),
                    help="Harness binary name (default: $OSS_CRS_TARGET_HARNESS)")
    ap.add_argument("--corpus", type=Path, default=None,
                    help="Directory of inputs to replay (default: canonical "
                         "/artifacts/corpus/<harness>, seeded from boot seeds)")
    ap.add_argument("--build-dir", default=None, help="Dir with coverage harness (default: coverage build via libCRS)")
    ap.add_argument("--out-dir", type=Path, default=Path("/work/coverage-report"))
    ap.add_argument("--timeout", type=int, default=900)
    args = ap.parse_args(argv)
    if not args.harness:
        print("crs-coverage: no harness (pass --harness <H> or set $OSS_CRS_TARGET_HARNESS)",
              file=sys.stderr)
        return 2

    corpus = args.corpus or corpus_dir(args.harness)
    # Make sure the pool reflects at least the boot seeds before measuring.
    seed_from_boot(corpus)
    if not corpus.exists() or not any(p.is_file() for p in corpus.iterdir()):
        print(f"corpus is empty: {corpus} — run `crs-fuzz start` "
              f"first, or pass --corpus <dir>", file=sys.stderr)
        return 2
    generate(args.harness, corpus, build_dir=args.build_dir, out_dir=args.out_dir, timeout=args.timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
