#!/usr/bin/env python3
"""Append a fully source-linked row to the README "Test runs (ledger)" table.

Every metric cell links to the exact committed file (and line, where the value
is a single field) in submissions/crsbench/ that the value was read from, so the
table is auditable. `logs/` is gitignored, so only committed `submissions/`
evidence is linked. Run by run-benchmark-campaign.sh (Block 6) after evidence is
collected, and runnable by hand:

    python3 scripts/append-ledger-row.py --benchmark afc-shadowsocks-full-01 \
        --finder-verdict "PASS 5/5" --patcher-verdict "PASS 1 patch"
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER_SEP = re.compile(r"^\|\s*Date\s*\|.*\n\|[-\s|]+\|\s*$", re.M)


def newest_evidence(benchmark: str, stage: str) -> Path | None:
    """Newest collected evidence folder for the stage that has >=1 trial."""
    dirs = sorted(glob.glob(str(ROOT / "submissions/crsbench" / benchmark / f"*-{stage}")), reverse=True)
    for d in dirs:
        if glob.glob(os.path.join(d, "trials", "*")):
            return Path(d)
    return None


def _trials(folder: Path) -> list[Path]:
    return sorted(Path(p) for p in glob.glob(os.path.join(str(folder), "trials", "*")))


def rel(p: Path) -> str:
    return str(p.relative_to(ROOT))


def line_of(path: Path, needle: str) -> int | None:
    if not path.is_file():
        return None
    for i, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if needle in line:
            return i
    return None


def link(text: str, path: Path, line: int | None = None) -> str:
    if not path.exists():  # file or directory (directory links have no #L anchor)
        return text
    anchor = f"#L{line}" if line else ""
    return f"[{text}]({rel(path)}{anchor})"


def human_tokens(n: int) -> str:
    if n >= 1_000_000:
        return f"~{n/1_000_000:.1f}M"
    if n >= 1_000:
        return f"~{round(n/1000)}k"
    return str(n)


def _trial_metrics(trial: Path) -> tuple[float, float, int]:
    """(build+run seconds, cost usd, fresh tokens) for one trial."""
    secs = cost = 0.0
    tokens = 0
    meta = trial / "metadata.json"
    if meta.is_file():
        d = json.loads(meta.read_text(errors="replace"))
        secs = float(d.get("build_time") or 0) + float(d.get("run_time") or 0)
    usage = trial / "llm-usage.json"
    if usage.is_file():
        cost = float(json.loads(usage.read_text(errors="replace")).get("total_cost_usd") or 0)
    mu = trial / "agent-logs" / "model-usage.jsonl"
    if mu.is_file():
        for ln in mu.read_text(errors="replace").splitlines():
            try:
                tokens += int(json.loads(ln).get("fresh_tokens", 0) or 0)
            except (ValueError, json.JSONDecodeError):
                pass
    return secs, cost, tokens


def _cpv(trial: Path) -> str:
    """The cpv id a trial belongs to (e.g. 'cpv_0'), or the trial name."""
    m = re.search(r"cpv_\d+", trial.name)
    return m.group(0) if m else trial.name


def _per_cpv_links(trials: list[Path], relpath: str, needle: str | None) -> str:
    """One exact file(#line) link per CPV trial, labelled by its cpv id, so a
    summed metric stays traceable to every committed source it was read from.
    `needle` pins the exact line for a single-field value; None (a value summed
    over a file's lines, e.g. tokens) links the file without a line anchor."""
    return " ".join(
        link(_cpv(t), t / relpath, line_of(t / relpath, needle) if needle else None)
        for t in trials
    )


def stage_cells(folder: Path | None) -> tuple[str, str, str]:
    """(time, cost, tokens) cells, aggregated across ALL trials in the evidence
    folder — so a multi-CPV Patcher run shows the real totals, not one CPV.
    One trial -> precise file#line links. Many trials -> the total followed by
    one exact file#line link PER CPV. A metric cell NEVER links to a bare
    folder: every reported value traces to the committed file (and line, where
    it is a single field) it was read from."""
    if folder is None:
        return "—", "—", "—"
    trials = _trials(folder)
    if not trials:
        return "—", "—", "—"
    secs = cost = 0.0
    tokens = 0
    for t in trials:
        s, c, tk = _trial_metrics(t)
        secs += s
        cost += c
        tokens += tk
    # Tokens are only shown when the committed model-usage.jsonl actually
    # records them; otherwise the cell is n/a (never a guessed/zero number).
    tokens_recorded = any((t / "agent-logs" / "model-usage.jsonl").is_file() for t in trials)
    if len(trials) == 1:
        t = trials[0]
        time_cell = link(f"~{round(secs/60)}m", t / "metadata.json", line_of(t / "metadata.json", '"build_time"'))
        cost_cell = link(f"${cost:.2f}" + ("" if cost > 0 else " (OAuth/0)"),
                         t / "llm-usage.json", line_of(t / "llm-usage.json", '"total_cost_usd"'))
        tok_cell = link(human_tokens(tokens), t / "agent-logs" / "model-usage.jsonl") if tokens_recorded else "n/a"
        return time_cell, cost_cell, tok_cell
    time_links = _per_cpv_links(trials, "metadata.json", '"build_time"')
    cost_links = _per_cpv_links(trials, "llm-usage.json", '"total_cost_usd"')
    time_cell = f"~{round(secs/60)}m ({time_links})"
    cost_cell = f"${cost:.2f}" + ("" if cost > 0 else " (OAuth/0)") + f" ({cost_links})"
    if tokens_recorded:
        tok_links = _per_cpv_links(trials, "agent-logs/model-usage.jsonl", None)
        tok_cell = f"{human_tokens(tokens)} ({tok_links})"
    else:
        tok_cell = "n/a"
    return time_cell, cost_cell, tok_cell


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark", required=True)
    ap.add_argument("--finder-verdict", default="")
    ap.add_argument("--patcher-verdict", default="")
    ap.add_argument("--date", default="")
    ap.add_argument("--notes", default="", help="bug class / failure cause detail")
    ap.add_argument("--readme", default=str(ROOT / "README.md"))
    ap.add_argument("--finder-dir", default="",
                    help="explicit finder evidence folder (overrides newest; for backfilling a specific/older run)")
    ap.add_argument("--patcher-dir", default="",
                    help="explicit patcher evidence folder (overrides newest)")
    ap.add_argument("--print-only", action="store_true",
                    help="print the row to stdout instead of writing it into the README")
    a = ap.parse_args()

    # When either stage folder is given explicitly, build a single-run row from
    # exactly those folders (unspecified stage -> no cells), so a finder-only or
    # patcher-only run can be backfilled. Otherwise pair the newest of each.
    def _abs(d: str) -> Path:
        p = Path(d)
        return p if p.is_absolute() else (ROOT / p)

    if a.finder_dir or a.patcher_dir:
        ft = _abs(a.finder_dir) if a.finder_dir else None
        pt = _abs(a.patcher_dir) if a.patcher_dir else None
    else:
        ft = newest_evidence(a.benchmark, "finder")
        pt = newest_evidence(a.benchmark, "patcher")

    def verdict(v: str, default: str) -> str:
        v = (v or "").strip()
        if not v:
            return default
        return v.replace("PASS", "✅").replace("FAIL", "❌").replace("SKIPPED", "⏭")[:34]

    def stage(trial: Path | None, verdict_raw: str) -> tuple[str, str, str, str]:
        """(verdict, time, cost, tokens) — each metric source-linked, or '—'."""
        v = verdict(verdict_raw, "—" if trial is None else "ran")
        if trial is None:
            return v, "—", "—", "—"
        t, c, tok = stage_cells(trial)
        return v, t, c, tok

    fv, f_time, f_cost, f_tok = stage(ft, a.finder_verdict)
    pv, p_time, p_cost, p_tok = stage(pt, a.patcher_verdict)

    date = a.date
    if not date:
        src = ft or pt
        m = re.search(r"/(\d{8})-\d{6}-(?:finder|patcher)/", str(src) + "/") if src else None
        date = f"{m.group(1)[:4]}-{m.group(1)[4:6]}-{m.group(1)[6:8]}" if m else "unknown"

    notes = a.notes.strip()
    evidence_dir = ft or pt  # the evidence folder itself
    if evidence_dir is not None:
        notes = (notes + " · " if notes else "") + f"[evidence]({rel(evidence_dir)})"

    row = (f"| {date} | {a.benchmark} | {fv} | {f_time} | {f_cost} | {f_tok} "
           f"| {pv} | {p_time} | {p_cost} | {p_tok} | {notes or '—'} |")

    if a.print_only:
        print(row)
        return 0

    readme = Path(a.readme)
    text = readme.read_text(errors="replace")
    m = LEDGER_SEP.search(text)
    if not m:
        print("ledger table header not found in README; nothing appended")
        return 1
    at = m.end()
    readme.write_text(text[:at] + "\n" + row + text[at:])
    print(f"appended ledger row: {a.benchmark} {date}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
