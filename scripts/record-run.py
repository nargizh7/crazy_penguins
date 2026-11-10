#!/usr/bin/env python3
"""Rewrite one benchmark's row in the README from real run artifacts.

Reads ground truth from the benchmark's .aixcc/meta.yaml and the verified
facts from the Finder/Patcher trial directories, then rebuilds that row's
mechanical columns. The Notes column is hand-written history plus one generated
"Latest run:" sentence that is replaced on each update.

    scripts/record-run.py --benchmark afc-mongoose-full-01            # show diff
    scripts/record-run.py --benchmark afc-mongoose-full-01 --apply    # write it
"""
from __future__ import annotations

import argparse
import difflib
import glob
import json
import os
import re
import sys
from pathlib import Path

SOLUTION = Path(__file__).resolve().parent.parent
EVALUATOR = SOLUTION / "CRC-Evaluate"
RESULTS = EVALUATOR / ".run/sanity/team-01/results/experiment-data"


def short_name(benchmark: str) -> str:
    stem = re.sub(r"^(afc|atlanta|asc)-", "", benchmark)
    stem = re.sub(r"-(full|delta)-\d+$", "", stem)
    for candidate in (stem, benchmark):
        if (EVALUATOR / f".run/sanity/team-01/finder-{candidate}.yaml").exists():
            return candidate
    return benchmark


def ground_truth(benchmark: str) -> dict:
    """Mode, harness count, expected CPVs and bug classes, from the benchmark itself."""
    import yaml

    meta = EVALUATOR / f"benchmarks/{benchmark}/.aixcc/meta.yaml"
    if not meta.exists():
        return {}
    m = yaml.safe_load(meta.read_text())
    harnesses = m.get("harness_files") or []
    vulns = [v for h in harnesses for v in (h.get("vulns") or [])]
    return {
        # Delta benchmarks carry both delta_mode and full_mode, so test delta first.
        "mode": "delta" if "delta_mode" in m else "full",
        "harnesses": len(harnesses),
        "expected_cpvs": sorted({v["vuln_keyword"] for v in vulns}),
        "bug_classes": sorted(
            {
                p["error_token"].split(": ")[-1]
                for v in vulns
                for p in (v.get("povs") or [])
            }
        ),
        "size_mb": sum(
            f.stat().st_size
            for f in (EVALUATOR / f"benchmarks/{benchmark}/pkgs").glob("*.tar.gz")
        )
        / 1048576,
    }


def find_trial(experiment: str, benchmark: str | None = None) -> Path | None:
    """Locate the trial to report on.

    A benchmark can have several experiments (e.g. team-01-finder-libjpeg and
    team-01-finder-libjpeg-amd64, one failed and one that found the bug). The
    config's short name only identifies one of them, so when a benchmark is
    given, search every experiment that ran it and prefer a trial that actually
    validated a CPV over one that did not.
    """
    hits = sorted(glob.glob(str(RESULTS / experiment / "**/trial-1"), recursive=True))
    if benchmark:
        stage = "patcher" if "patcher" in experiment else "finder"
        for other in sorted(RESULTS.glob(f"team-01-{stage}-*")):
            if other.name == experiment:
                continue
            hits += sorted(glob.glob(str(other / f"**/{benchmark}/**/trial-1"), recursive=True))

    def scored(path: str) -> tuple[int, str]:
        p = Path(path)
        try:
            cpvs = json.loads((p / "metadata.json").read_text()).get("cpvs_found") or []
        except (OSError, ValueError):
            cpvs = []
        return (2 if cpvs else (1 if (p / ".success").exists() else 0), path)

    return Path(max(hits, key=scored)) if hits else None


def finder_facts(experiment: str, benchmark: str | None = None) -> dict:
    trial = find_trial(experiment, benchmark)
    if not trial:
        return {"verdict": None}
    meta = json.loads((trial / "metadata.json").read_text()) if (trial / "metadata.json").exists() else {}
    cpvs = meta.get("cpvs_found") or []
    proofs, rounds = [], []
    for led in glob.glob(str(trial / "output/logs/crs/*/log_dir/agent/evidence/ledger.jsonl")):
        for line in open(led):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("kind") == "proof" and r.get("status") == "submitted":
                frames = r.get("project_frames") or [""]
                proofs.append((r.get("observed_crash_class"), frames[0], r.get("claim_trace")))
            if r.get("kind") == "model":
                rounds.append(r.get("timed_out"))
    streams = {
        os.path.basename(f): sum(1 for _ in open(f))
        for f in glob.glob(str(trial / "output/logs/crs/*/log_dir/agent/*stream*.jsonl"))
    }
    failure_kind, failure_reason = finder_failure(trial)
    completed = (trial / ".success").exists()
    return {
        "trial": trial,
        "verdict": (
            "pass" if (completed and cpvs)
            else "invalid" if failure_kind
            else "fail"
        ),
        "failure_kind": failure_kind,
        "failure_reason": failure_reason,
        "completed": completed,
        "cpvs": cpvs,
        "build_time": meta.get("build_time"),
        "run_time": meta.get("run_time"),
        "proofs": proofs,
        "rounds": rounds,
        "streams": streams,
    }


def finder_failure(trial: Path) -> tuple[str | None, str | None]:
    """Return a proven external/model failure, not a generic no-CPV result."""
    logs = []
    for pattern in (
        "output/logs/docker-compose.*.log",
        "output/logs/crs/*/*.log",
        "output/logs/crs/*/log_dir/agent/evidence/ledger.jsonl",
    ):
        for path in trial.glob(pattern):
            try:
                logs.append(path.read_text(errors="replace"))
            except OSError:
                pass
    text = "\n".join(logs)
    lower = text.lower()
    if "cyber-related safeguards" in lower or (
        "usage policy" in lower and "unable to respond" in lower
    ):
        return "policy", "Anthropic cyber-safety policy rejection"
    if "usage limit" in lower or "rate limit" in lower or "rate_limit" in lower:
        return "account-limit", "Anthropic account or rate limit"

    ledger = trial / "output/logs/crs/team-01-finder/log_dir/agent/evidence/ledger.jsonl"
    if ledger.exists():
        for line in reversed(ledger.read_text(errors="replace").splitlines()):
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get("kind") != "model":
                continue
            rc = event.get("returncode")
            if event.get("status") == "failed" or rc not in (None, 0):
                return "model-exit", f"model process failed (exit code {rc})"
            break
    return None, None


def patcher_facts(experiment: str, benchmark: str | None = None) -> dict:
    trial = find_trial(experiment, benchmark)
    if not trial:
        return {"verdict": None}
    produced = 0
    log = trial / "worker.log"
    if log.exists():
        hits = re.findall(r"(\d+) patches produced", log.read_text())
        produced = int(hits[-1]) if hits else 0
    empty_logs = all(
        p.stat().st_size == 0
        for p in glob.glob(str(trial / "output/logs/crs/*/"), recursive=False)
        for p in Path(p).glob("*.log")
    ) if glob.glob(str(trial / "output/logs/crs/*/*.log")) else False
    no_startup_inputs = False
    for marker in trial.glob("output/logs/crs/*/patcher-runtime.jsonl"):
        try:
            no_startup_inputs = '"event": "no_startup_inputs"' in marker.read_text(
                errors="replace"
            )
        except OSError:
            pass
        if no_startup_inputs:
            break
    return {
        "trial": trial,
        "verdict": "pass" if produced else "fail",
        "produced": produced,
        "empty_logs": empty_logs,
        "no_startup_inputs": no_startup_inputs,
    }


def preserve_manual_notes(cell: str, attempted: bool) -> str:
    """Drop stale generated status while preserving hand-written history."""
    cell = re.sub(r"\s*Latest run: .*?\.\s*$", "", cell).strip()
    if attempted:
        cell = re.sub(r"^not yet tested,?\s*", "", cell).strip()
    return cell


def entrypoint(short: str) -> str | None:
    cfg = EVALUATOR / f".run/sanity/team-01/finder-{short}.yaml"
    if not cfg.exists():
        return None
    m = re.search(r"CRS_ENTRYPOINT:\s*(\S+)", cfg.read_text())
    return m.group(1) if m else None


def bundles(benchmark: str) -> dict:
    out = {}
    for stage in ("finder", "patcher"):
        # Matches both "<stamp>-finder" and "<stamp>-finder-failed" bundles.
        hits = sorted(glob.glob(str(SOLUTION / f"submissions/crsbench/{benchmark}/*-{stage}*")))
        if not hits:
            out[stage] = "—"
            continue
        # A benchmark can have both a failed attempt and a later successful one.
        # Link the successful bundle so the link agrees with the verdict cell,
        # and only fall back to a "-failed" bundle when that is all there is.
        ok = [h for h in hits if not h.endswith("-failed")]
        chosen = (ok or hits)[-1]
        label = stage if chosen in ok else f"{stage} (failed run)"
        out[stage] = f"[{label}]({os.path.relpath(chosen, SOLUTION)}/)"
    return out


def build_row(benchmark: str, old_cells: list[str]) -> list[str]:
    gt = ground_truth(benchmark)
    s = short_name(benchmark)
    f = finder_facts(f"team-01-finder-{s}", benchmark)
    p = patcher_facts(f"team-01-patcher-{s}", benchmark)
    b = bundles(benchmark)

    # An attempted stage must never be recorded without a repository-backed,
    # clickable evidence link. Collection precedes README generation in the
    # campaign; fail loudly if that ordering or collection ever breaks.
    if f["verdict"] is not None and b["finder"] == "—":
        raise RuntimeError(f"Finder evidence bundle is missing for {benchmark}")
    if p["verdict"] is not None and b["patcher"] == "—":
        raise RuntimeError(f"Patcher evidence bundle is missing for {benchmark}")

    cells = list(old_cells)
    if gt:
        cells[1] = gt["mode"]
        cells[2] = f"{gt['size_mb']:.1f}MB"
        cells[3] = str(gt["harnesses"])
        cells[4] = ", ".join(gt["bug_classes"]) or cells[4]
        # Same threshold as run-benchmark-campaign.sh's own guard, so this
        # column can never say something the tooling itself disagrees with.
        n = gt["harnesses"]
        if "excluded" in cells[5] or "Not recommended" in cells[5]:
            pass  # leave organizer-excluded / deprioritized notes as-is
        elif n >= 5:
            cells[5] = (f"⚠️ Not safe — {n} harnesses, needs "
                        f"`--allow-high-harness-count` (full rebuild per harness; "
                        f"7-harness wireshark crashed Docker, 318GB)")
        else:
            cells[5] = f"✅ Safe — {n} harness{'es' if n != 1 else ''}, low rebuild risk"

    # The attempt count and entrypoint are history this script cannot derive from
    # a single trial, so carry the existing "(3x, `run_crs`)" parenthetical over
    # verbatim rather than silently dropping it.
    history = ""
    m = re.search(r"\(([^)]*\d+x[^)]*)\)", cells[6])
    if m:
        history = f" ({m.group(1)})"
    elif entry := entrypoint(s):
        history = f" (`{entry}`)"

    if f["verdict"] == "pass":
        n, total = len(f["cpvs"]), len(gt.get("expected_cpvs") or f["cpvs"])
        cells[6] = f"✅ pass — {n}/{total} CPV{history}"
    elif f["verdict"] == "invalid":
        cells[6] = f"❌ invalid run — {f['failure_reason']}{history}"
    elif f["verdict"] == "fail":
        cells[6] = f"❌ no validated CPV{history}"
    cells[7] = b["finder"]

    if p["verdict"] == "pass":
        cells[8] = f"✅ {p['produced']} patch(es)"
    elif p["verdict"] == "fail":
        if p.get("no_startup_inputs"):
            why = "; no startup inputs"
        elif p["empty_logs"]:
            why = "; no CRS runtime logs"
        else:
            why = ""
        cells[8] = f"❌ 0 patches{why}"
    elif f["verdict"] == "pass":
        cells[8] = "— not attempted: Finder-only run"
    elif f["verdict"] == "invalid":
        cells[8] = "— not attempted: invalid Finder run"
    elif f["verdict"] == "fail":
        cells[8] = "— not attempted: Finder produced no CPV"
    cells[9] = b["patcher"]

    # Notes are hand-written history plus one generated "Latest run" sentence.
    cells[10] = preserve_manual_notes(
        cells[10], f["verdict"] is not None or p["verdict"] is not None
    )
    note = []
    if f["verdict"] == "pass" and f["proofs"]:
        cls, frame, claim = f["proofs"][0]
        frame = re.sub(r"^#N <addr> in ", "", frame)
        note.append(f"{cls} in `{frame}` (claim {claim})")
    if f.get("rounds") and any(f["rounds"]):
        n = len(f["streams"])
        if n > 1:
            note.append(f"round 1 timed out, resumed across {n} rounds total")
        else:
            note.append(
                "round 1 timed out with no round 2 - check CRS_RUN_BUDGET is "
                "set on this config, its absence caps the WHOLE investigation "
                "at 1800s default, not just one round"
            )
    if f["verdict"] == "invalid":
        note.append(
            f"Finder invalid: {f['failure_reason']} (not a Finder-quality result); "
            f"evidence: {b['finder']}"
        )
    elif f["verdict"] == "fail":
        state = "completed" if f.get("completed") else "did not complete successfully"
        note.append(
            f"Finder failed: trial {state} without a validated CPV; exact cause "
            f"not proven by logs; evidence: {b['finder']}"
        )
    if f.get("build_time"):
        note.append(f"build {f['build_time']:.0f}s, run {f['run_time']:.0f}s")
    if p["verdict"] == "fail":
        if p.get("no_startup_inputs"):
            reason = "started but found no PoV/diff/seed/bug-candidate inputs"
        elif p["empty_logs"]:
            reason = (
                "produced 0 patches and no CRS runtime logs; "
                "entrypoint/config failure inferred"
            )
        else:
            reason = "produced 0 patches; exact cause not proven by logs"
        note.append(f"Patcher failed: {reason}; evidence: {b['patcher']}")
    if note:
        stamp = "Latest run: " + "; ".join(note) + "."
        if stamp not in cells[10]:
            cells[10] = (cells[10].rstrip() + " " + stamp).strip()
    return cells


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark", required=True)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--readme", default=str(SOLUTION / "README.md"))
    a = ap.parse_args()

    path = Path(a.readme)
    lines = path.read_text().splitlines(keepends=True)
    idx = next(
        (i for i, l in enumerate(lines)
         if l.startswith("| [`") and f"[`{a.benchmark}`]" in l and l.count("|") == 12),
        None,
    )
    if idx is None:
        print(f"No table row found for {a.benchmark}", file=sys.stderr)
        return 1

    old = lines[idx]
    cells = [c.strip() for c in old.strip().strip("\n").strip().strip("|").split("|")]
    if len(cells) != 11:
        print(f"Unexpected column count {len(cells)} in row", file=sys.stderr)
        return 1

    new = "| " + " | ".join(build_row(a.benchmark, cells)) + " |\n"
    if new == old:
        print("Row already up to date.")
    else:
        sys.stdout.writelines(
            difflib.unified_diff([old], [new], fromfile="README.md (old row)",
                                 tofile="README.md (new row)")
        )
        if a.apply:
            lines[idx] = new
            path.write_text("".join(lines))
            print("\nApplied. Review with: git diff README.md")
        else:
            print("\nDry run. Re-run with --apply to write it.")

    print("\nFailure causes and evidence links are recorded directly in the README row.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
