#!/usr/bin/env python3
"""Offline check: when does the Finder's plan first put an agent on each CPV's code?

For every (benchmark, harness) pair given, this unpacks the benchmark's source
tarball, runs the Finder's real boot planning (areas, Fossil/Git tamper scan,
delta focus) and then simulates scheduler rounds in which every task finishes
without evidence. It reports, for each CPV, the first round, worker type and
area whose files cover the CPV's fixed file or crashing function.

The CPV answers (.aixcc fix patches and crash logs) are read only by this
script to score the plan. They are never given to the Finder.

Usage (from the repository root):
  uv run --project crs/crs-finder-claude-code python \
      scripts/weak-benchmark-plan-check.py [--rounds 12] [--capacity 6] \
      [--benchmarks-root CRC-Evaluate/benchmarks] [--json out.json] \
      atlanta-libssh2-delta-01:ssh2_client_fuzzer ...
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "crs" / "crs-finder-claude-code"))

from crs.src.area_planner import detect_project_root  # noqa: E402
from crs.src.discovery_state import DiscoveryState  # noqa: E402
from crs.src.limits import Budget  # noqa: E402
from crs.src.scheduler import FinderScheduler  # noqa: E402
from crs.src.tamper import find_tampered_files  # noqa: E402

DEFAULT_PAIRS = [
    "atlanta-pcre2-full-01:pcre2_fuzzer",
    "afc-sqlite3-full-01:customfuzz3",
    "atlanta-libssh2-delta-01:ssh2_client_fuzzer",
    "atlanta-file-delta-01:magic_fuzzer_loaddb",
]
FRAME = re.compile(r"^\s+#(\d+) 0x[0-9a-f]+ in (\S+) (/src/[^:\s]+)")
SKIP_FRAME = ("/src/llvm-project/", "/compiler-rt/", "/libfuzzer/")
JAVA_FRAME = re.compile(r"^\s+at ([\w.$]+)\.([\w$<>]+)\(([\w$]+\.java):\d+\)")
SKIP_JAVA = ("java.", "jdk.", "sun.", "com.code_intelligence.jazzer.", "org.junit.")
SOURCE_SUFFIXES = (".c", ".cc", ".cpp", ".h", ".hpp", ".in", ".java")


def cpv_targets(cpv_dir: Path) -> dict:
    """Files the fix patch touches and the project frames of the crash stack."""
    files, functions = set(), set()
    for patch in sorted((cpv_dir / "patches").glob("*")):
        for line in patch.read_text(errors="replace").splitlines():
            if line.startswith("+++ ") and not line.startswith("+++ /dev/null"):
                name = line[4:].split("\t")[0].strip()
                files.add(name[2:] if name.startswith("b/") else name)
    for log in sorted((cpv_dir / "logs").glob("*.log"))[:1]:
        java_frames = 0
        for line in log.read_text(errors="replace").splitlines():
            java = JAVA_FRAME.match(line)
            if java and not java.group(1).startswith(SKIP_JAVA) and java_frames < 6:
                java_frames += 1
                functions.add(java.group(2))
                files.add(java.group(3))
                continue
            match = FRAME.match(line)
            if not match or any(part in match.group(3) for part in SKIP_FRAME):
                continue
            if int(match.group(1)) > 6:
                break
            functions.add(match.group(2))
            # /src/<project>/<relative path> -> relative path
            files.add(match.group(3).split("/", 3)[-1] if match.group(3).count("/") >= 3 else match.group(3))
    return {"files": sorted(f for f in files if f.endswith(SOURCE_SUFFIXES)), "functions": sorted(functions)}


def _same_file(target: str, area_file: str) -> bool:
    left, right = target.lstrip("./"), str(area_file).lstrip("./")
    return left == right or left.endswith("/" + right) or right.endswith("/" + left)


def covers(area: dict, target: dict) -> str:
    """'function', 'file' or '' — how closely an area covers a CPV."""
    if set(area.get("functions") or []) & set(target["functions"]):
        return "function"
    if any(_same_file(t, f) for t in target["files"] for f in area.get("files") or []):
        return "file"
    return ""


def source_name(benchmark: Path) -> str:
    """The source directory name from the Dockerfile's last WORKDIR, as crsbench reads it."""
    for line in reversed((benchmark / "Dockerfile").read_text().splitlines()):
        match = re.match(r"WORKDIR\s+(\S+)", line.strip(), re.I)
        if match:
            return match.group(1).rstrip("/").rsplit("/", 1)[-1]
    return benchmark.name


def unpack(benchmark: Path, work: Path) -> Path:
    """Extract the benchmark source tarball; return the repository directory."""
    name = source_name(benchmark)
    tarball = benchmark / "pkgs" / f"{name}.tar.gz"
    if not tarball.exists():
        raise RuntimeError(f"no pkgs/{name}.tar.gz")
    with tarfile.open(tarball) as archive:
        archive.extractall(work, filter="data")
    if (work / name).is_dir():
        return work / name
    roots = [p for p in work.iterdir() if p.is_dir()]
    return roots[0] if len(roots) == 1 else work


def all_pairs(benchmarks_root: Path) -> list[str]:
    return [f"{benchmark.name}:{harness.name}"
            for benchmark in sorted(benchmarks_root.iterdir())
            for harness in sorted((benchmark / ".aixcc").glob("*"))
            if harness.is_dir() and any(harness.glob("cpv_*"))]


def check(benchmarks_root: Path, pair: str, rounds: int, capacity: int) -> dict:
    name, harness = pair.split(":", 1)
    benchmark = benchmarks_root / name
    aixcc = benchmark / ".aixcc"
    delta = "delta_mode:" in (aixcc / "meta.yaml").read_text()
    diffs = [aixcc / "ref.diff"] if delta and (aixcc / "ref.diff").exists() else []
    cpvs = {p.name: cpv_targets(p) for p in sorted((aixcc / harness).glob("cpv_*"))}

    with tempfile.TemporaryDirectory(prefix="weak-plan-") as tmp:
        tmp = Path(tmp)
        source = unpack(benchmark, tmp / "src")
        # The same project root the Finder derives at boot (supervised_workflow).
        project = detect_project_root(source, harness)
        state = DiscoveryState(tmp / "state", harness, source_dir=source, project_dir=project)
        state.create_initial_areas(diffs)
        tampered = [] if diffs else find_tampered_files(source)
        if tampered:
            state.add_tampered_areas(tampered)
        areas = [dict(a) for a in state.areas]
        scheduler = FinderScheduler(state, Budget(28800))

        first: dict[str, dict] = {}
        timeline = []
        for index in range(1, rounds + 1):
            tasks = scheduler.choose_work(active=0, capacity=capacity)
            if not tasks:
                break
            area_by_id = {a["id"]: a for a in state.areas}
            row = []
            for task in tasks:
                area = area_by_id.get(task.get("area_id"), {})
                row.append(f"{task.get('worker_type')}@{task.get('area_id')}")
                for cpv, target in cpvs.items():
                    how = covers(area, target)
                    if how and cpv not in first:
                        first[cpv] = {"round": index, "worker": task.get("worker_type"),
                                      "area": task.get("area_id"), "match": how}
            timeline.append(row)
            scheduler.observe_results([
                {"task_id": t["id"], "status": "completed", "worker_type": t.get("worker_type"),
                 "area_id": t.get("area_id"), "evidence": []} for t in tasks])

    result = {"benchmark": name, "harness": harness, "mode": "delta" if delta else "full",
              "areas": [{k: a.get(k) for k in ("id", "kind", "priority", "files", "functions")}
                        for a in areas],
              "tampered": tampered, "timeline": timeline, "cpvs": {}}
    for cpv, target in cpvs.items():
        planned = [a["id"] for a in areas if covers(a, target)]
        result["cpvs"][cpv] = {"target": target, "areas": planned, "first_task": first.get(cpv)}
    return result


def report(result: dict) -> str:
    out = [f"## {result['benchmark']} / {result['harness']} ({result['mode']})",
           f"areas planned: {len(result['areas'])}; tampered files: "
           f"{[t.get('file') for t in result['tampered']] or 'none'}"]
    for cpv, info in result["cpvs"].items():
        first = info["first_task"]
        where = (f"round {first['round']} as {first['worker']} on {first['area']} ({first['match']} match)"
                 if first else "NEVER in the simulated rounds")
        out.append(f"- {cpv}: {', '.join(info['target']['files'])} "
                   f"[{', '.join(info['target']['functions'][:3])}] -> "
                   f"areas {info['areas'] or 'NONE'}; first agent: {where}")
    for index, row in enumerate(result["timeline"][:4], 1):
        out.append(f"  round {index}: {', '.join(row)}")
    return "\n".join(out)


def summary(results: list[dict]) -> str:
    rows = ["| Benchmark | Harness | Mode | CPV | First agent round | Worker | Match |",
            "| --- | --- | --- | --- | ---: | --- | --- |"]
    for r in results:
        if "error" in r:
            rows.append(f"| {r['benchmark']} | {r['harness']} | — | — | ERROR | {r['error'][:80]} | |")
            continue
        for cpv, info in r["cpvs"].items():
            first = info["first_task"] or {}
            rows.append(f"| {r['benchmark']} | {r['harness']} | {r['mode']} | {cpv} | "
                        f"{first.get('round', 'never')} | {first.get('worker', '')} | {first.get('match', '')} |")
    return "\n".join(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("pairs", nargs="*", default=DEFAULT_PAIRS)
    parser.add_argument("--benchmarks-root", type=Path, default=REPO / "CRC-Evaluate" / "benchmarks")
    parser.add_argument("--rounds", type=int, default=12)
    parser.add_argument("--capacity", type=int, default=6)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--all", action="store_true", help="every benchmark harness that has CPVs")
    parser.add_argument("--quiet", action="store_true", help="only the summary table")
    args = parser.parse_args()
    pairs = all_pairs(args.benchmarks_root) if args.all else args.pairs
    results = []
    for pair in pairs:
        try:
            results.append(check(args.benchmarks_root, pair, args.rounds, args.capacity))
        except Exception as exc:  # one broken benchmark must not end the sweep
            name, harness = pair.split(":", 1)
            results.append({"benchmark": name, "harness": harness, "error": f"{type(exc).__name__}: {exc}"})
    if not args.quiet:
        print("\n\n".join(report(r) for r in results if "error" not in r))
    print(summary(results))
    if args.json:
        args.json.write_text(json.dumps(results, indent=2))
    missed = sum(1 for r in results for c in r.get("cpvs", {}).values() if not c["first_task"])
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
