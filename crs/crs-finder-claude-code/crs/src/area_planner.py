"""Deterministic source and delta partitioning for the discovery frontier."""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"}
SINK_PATTERN = re.compile(
    r"\b(memcpy|memmove|strcpy|strncpy|sprintf|malloc|calloc|realloc|free)\b"
)
PARSER_PATTERN = re.compile(r"\b(parse|decode|read|load|dispatch|handle|process)\w*\b", re.I)
FEATURE_PATTERN = re.compile(
    r"^\+.*(?:#\s*(?:if|ifdef|ifndef)|getenv\s*\(|feature|config|mode|dispatch)",
    re.I,
)
DIFF_FILE = re.compile(r"^\+\+\+\s+(?:b/)?([^\t\n]+)")
HUNK = re.compile(r"^@@[^@]*@@\s*(.*)$")


def _id(kind: str, key: str) -> str:
    return f"{kind}-{hashlib.sha256(key.encode()).hexdigest()[:10]}"


def _area(kind, harness, files, functions, priority, signals, key, proposals=None):
    return {
        "id": _id(kind, key),
        "kind": kind,
        "harness": harness,
        "files": sorted(set(files)),
        "functions": sorted(set(functions)),
        "priority": float(priority),
        "signals": sorted(set(signals)),
        "status": "open",
        "seed_config_proposals": list(proposals or [])[:16],
    }


def diff_areas(diffs: list[Path], harness: str) -> list[dict]:
    grouped = {}
    for diff in diffs:
        try:
            lines = diff.read_text(errors="replace").splitlines()
        except OSError:
            continue
        current_file = ""
        current_function = ""
        feature = False
        for line in lines:
            file_match = DIFF_FILE.match(line)
            if file_match:
                current_file = file_match.group(1)
                current_function = ""
                feature = False
                continue
            hunk_match = HUNK.match(line)
            if hunk_match:
                current_function = hunk_match.group(1).strip()
            if current_file and line.startswith("+") and not line.startswith("+++"):
                key = (current_file, current_function or "<unknown>")
                item = grouped.setdefault(key, {"feature": False, "sinks": False, "proposals": []})
                item["feature"] |= bool(FEATURE_PATTERN.search(line))
                item["sinks"] |= bool(SINK_PATTERN.search(line))
                tokens = re.findall(r'"([A-Za-z_][A-Za-z_0-9./-]{2,31})"|\b(0x[0-9A-Fa-f]+|[1-9][0-9]{1,9})\b', line)
                for token in tokens:
                    value = next((part for part in token if part), "")
                    if value and value not in item["proposals"]:
                        item["proposals"].append(value)
    areas = []
    for (filename, function), evidence in grouped.items():
        signals = ["delta"]
        priority = 120
        kind = "delta-function"
        if evidence["feature"]:
            signals.append("changed-feature-path")
            priority += 20
            kind = "delta-feature"
        if evidence["sinks"]:
            signals.append("memory-sink")
            priority += 10
        areas.append(_area(
            kind, harness, [filename], [] if function == "<unknown>" else [function],
            priority, signals, f"{filename}:{function}", evidence["proposals"],
        ))
    return sorted(areas, key=lambda area: (-area["priority"], area["id"]))


def _bounded_source_paths(source_dir: Path):
    maximum = max(100, int(os.getenv("CRS_AREA_SCAN_MAX_FILES", "4000")))
    inspected = 0
    for root, directories, filenames in os.walk(source_dir):
        # Generated/vendor metadata is not a useful first reconnaissance pass.
        directories[:] = sorted(
            item for item in directories
            if item not in {".git", ".hg", ".svn", "node_modules", "BUILD_OUT_DIR"}
        )
        for filename in sorted(filenames):
            path = Path(root) / filename
            if path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            yield path
            inspected += 1
            if inspected >= maximum:
                return


def source_areas(source_dir: Path | None, harness: str, limit: int = 10) -> list[dict]:
    if source_dir is None or not source_dir.exists():
        return []
    scored = []
    # Large upstream projects can contain hundreds of thousands of generated
    # files. Reconnaissance must not consume the discovery budget before the
    # fuzzer starts, so scan a deterministic, configurable prefix.
    for path in _bounded_source_paths(source_dir):
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
            text = path.read_text(errors="replace")
        except OSError:
            continue
        score = 0
        signals = []
        if harness in text or harness in path.name:
            score += 100
            signals.append("harness-reference")
        sink_count = len(SINK_PATTERN.findall(text))
        if sink_count:
            score += min(30, sink_count * 3)
            signals.append("memory-sink")
        parser_count = len(PARSER_PATTERN.findall(text))
        if parser_count:
            score += min(20, parser_count)
            signals.append("parser-or-dispatch")
        if score:
            relative = str(path.relative_to(source_dir))
            scored.append((score, relative, signals))
    return [
        _area("source-file", harness, [filename], [], 50 + score, signals, filename)
        for score, filename, signals in sorted(scored, key=lambda item: (-item[0], item[1]))[:limit]
    ]


def plan_areas(harness: str, source_dir: Path | None, diffs: list[Path] | None) -> list[dict]:
    deltas = diff_areas(list(diffs or []), harness)
    sources = source_areas(source_dir, harness, max(0, 15 - len(deltas)))
    areas = deltas + [area for area in sources if not any(
        set(area["files"]) & set(existing["files"]) for existing in deltas
    )]
    if not areas:
        areas = [_area(
            "harness", harness, [], [harness], 100, ["harness-entry"], harness,
        )]
    return areas[:15]
