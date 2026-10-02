"""Candidate claims, replay identities, and SAN2PATCH-derived reconciliation.

Execution facts and source-level hypotheses are deliberately separate. Reconciliation
can steer later work and enrich the Patcher handoff; it never approves or rejects a PoV.
"""
from __future__ import annotations

import hashlib
import re
import time
from pathlib import Path
from typing import Any

from crs.src.schemas import SchemaError, atomic_write_json, load_json

_ASAN = re.compile(r"ERROR: AddressSanitizer: ([^\n]+)")
_ACCESS = re.compile(r"\b(READ|WRITE) of size (\d+)")
_FRAME = re.compile(r"^#\d+\s+.*?(?P<function>[A-Za-z_~][^\s(]*)?.*?(?P<file>/src/[^:\s]+):(?P<line>\d+)", re.M)


def normalize_asan_class(headline: str) -> str:
    """Name an ASan headline the way CRSBench does, then map prose headlines to slugs.

    CRSBench (crash_signature._normalize_asan_crash_type) strips the variable
    "on address/at 0x/READ of size" tail. Multi-word headlines are mapped to the
    report names ASan prints in its SUMMARY line so every class has one spelling.
    """
    raw = headline.strip()
    lowered = raw.lower()
    if lowered.startswith("attempting double-free"):
        return "double-free"
    if lowered.startswith("attempting free on address which was not malloc"):
        return "invalid-free"
    if lowered.startswith(("out of memory", "allocator is out of memory")):
        return "out-of-memory"
    if lowered.startswith("requested allocation size"):
        return "allocation-size-too-big"
    if "rss limit" in lowered:
        return "rss-limit-exceeded"
    match = re.match(
        r"(.+?)(?:\s+on\s+address|\s+on\s+unknown|\s+on\s+pc|\s+at\s+0x|\s+READ of size|\s+WRITE of size|$)",
        raw,
    )
    normalized = (match.group(1).strip() if match else raw) or "unknown"
    first = normalized.split()[0].rstrip(":")
    return first if "-" in first or first.isupper() else normalized


def normalize_frame(line: str) -> str:
    line = re.sub(r"^#\d+", "#N", line.strip())
    return re.sub(r"0x[0-9a-fA-F]+", "<addr>", line)


_STACK_FRAME = re.compile(
    r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+(?P<function>\S+)\s+(?P<file>/src/[^:\s]+):(?P<line>\d+)")
_STACK_SECTION = re.compile(r"\b(allocated|freed) by thread", re.I)
_REGION = re.compile(r"is located \d+ bytes (to the left of|to the right of|inside of) \d+-byte region")


def _stack_sections(logs: str) -> dict[str, list[dict[str, str]]]:
    """Split ASan's report into the crash stack and its allocation/free stacks."""
    sections: dict[str, list[dict[str, str]]] = {"crash": [], "allocated": [], "freed": []}
    current = "crash"
    for line in logs.splitlines():
        header = _STACK_SECTION.search(line)
        if header:
            current = header.group(1).lower()
            continue
        frame = _STACK_FRAME.search(line)
        if frame:
            sections[current].append(frame.groupdict())
    return sections


def _memory_region(logs: str) -> str:
    """Coarse lifetime object: which kind of memory, and on which side of it."""
    region = _REGION.search(logs)
    if region:
        return "heap:" + region.group(1).replace("to the ", "").replace(" of", "").replace(" ", "-")
    if "is located in stack of thread" in logs:
        return "stack"
    if re.search(r"is located \d+ bytes .* of global variable", logs):
        return "global"
    return ""


def parse_manifestation(logs: str) -> dict[str, Any]:
    finding = _ASAN.search(logs)
    access = _ACCESS.search(logs)
    project_frames = [
        normalize_frame(line) for line in logs.splitlines()
        if re.search(r"#\d+ .*?/src/", line)
    ]
    sections = _stack_sections(logs)
    # ASan indents frames, so use the first project frame of the crash stack.
    top = sections["crash"][0] if sections["crash"] else None
    first = None if top else _FRAME.search(logs)
    if top:
        location, function = f"{top['file']}:{top['line']}", top["function"]
    else:
        location = f"{first.group('file')}:{first.group('line')}" if first else ""
        function = first.group("function") if first and first.group("function") else ""
    site = lambda frames: f"{frames[0]['function']}@{frames[0]['file']}" if frames else ""
    return {
        "sanitizer_class": normalize_asan_class(finding.group(1)) if finding else "",
        "access_type": access.group(1) if access else "",
        "access_size": int(access.group(2)) if access else None,
        "faulting_location": location,
        "faulting_function": function,
        "project_frames": project_frames,
        # Steering-only context (R-31); replay_signature never reads these keys.
        "call_path": [frame["function"] for frame in sections["crash"][:4]],
        "allocation_site": site(sections["allocated"]),
        "free_site": site(sections["freed"]),
        "memory_region": _memory_region(logs),
    }


def replay_signature(manifestation: dict[str, Any], harness: str) -> dict[str, Any] | None:
    if not manifestation.get("sanitizer_class") or not manifestation.get("project_frames"):
        return None
    payload = {
        "harness": harness,
        "sanitizer_class": manifestation["sanitizer_class"],
        "faulting_location": manifestation.get("faulting_location", ""),
        "access_type": manifestation.get("access_type", ""),
        "access_size": manifestation.get("access_size"),
        "project_frames": manifestation["project_frames"],
    }
    digest = hashlib.sha256(repr(sorted(payload.items())).encode()).hexdigest()
    return {"digest": digest, **payload}


def _hypotheses(claim: dict[str, Any]) -> list[dict[str, Any]]:
    values = claim.get("source_mechanism_hypotheses")
    if isinstance(values, list):
        return [value for value in values if isinstance(value, dict)]
    legacy = claim.get("bug_class") or claim.get("expected_bug_class")
    if isinstance(legacy, str) and legacy:
        return [{"bug_class": legacy, "source_refs": claim.get("source_refs", [])}]
    return []


def reconcile(manifestation: dict[str, Any], claim: dict[str, Any]) -> dict[str, Any]:
    """Compare observed manifestation with untrusted source hypotheses.

    This is intentionally conservative: absence of evidence is unknown, multiple
    plausible mechanisms are ambiguous, and disagreement is only a steering signal.
    """
    hypotheses = _hypotheses(claim)
    observed = manifestation.get("sanitizer_class", "")
    evidence = [str(value) for value in claim.get("debug_evidence_paths", []) if value]
    if not observed or not hypotheses:
        status = "unknown"
    else:
        classes = {
            str(item.get("bug_class") or item.get("mechanism") or "").lower()
            for item in hypotheses
        } - {""}
        if not classes:
            status = "unknown"
        elif len(classes) > 1:
            status = "ambiguous"
        elif observed.lower() in classes or any(
            token in next(iter(classes)) for token in observed.lower().split("-") if len(token) > 3
        ):
            status = "consistent"
        else:
            status = "contradictory"
    return {
        "observed_manifestation": manifestation,
        "source_mechanism_hypotheses": hypotheses,
        "reconciliation_status": status,
        "reconciliation_evidence_paths": evidence,
    }


def claim_path(candidate: Path) -> Path:
    return candidate.parent / f"{candidate.name}.claim.json"


def ensure_claim(candidate: Path, *, candidate_id: str, harness: str, producer: str) -> dict[str, Any]:
    path = claim_path(candidate)
    try:
        claim = load_json(path)
    except (OSError, ValueError, SchemaError):
        claim = {}
    claim.setdefault("candidate_id", candidate_id)
    claim.setdefault("harness", harness)
    claim.setdefault("producer", producer)
    claim.setdefault("area_id", "")
    claim.setdefault("hypothesis_id", "")
    claim.setdefault("source_refs", [])
    claim.setdefault("format_profile_id", "")
    claim.setdefault("generator_id", "")
    try:
        input_size = candidate.stat().st_size
    except OSError:
        input_size = 0
    claim.setdefault("input_size", input_size)
    claim.setdefault("expected_bug_class", str(claim.get("bug_class", "")))
    claim.setdefault("expected_sink", str(claim.get("function", "")))
    claim.setdefault("replay_status", "pending")
    claim.setdefault("replay_signature", None)
    claim.setdefault("semantic_cluster", None)
    claim.setdefault("claim_trace", "unknown")
    claim.setdefault("coverage_snapshot_id", "")
    claim.setdefault("debug_evidence_paths", [])
    claim.setdefault("observed_manifestation", {})
    claim.setdefault("source_mechanism_hypotheses", _hypotheses(claim))
    claim.setdefault("reconciliation_status", "unknown")
    claim.setdefault("reconciliation_evidence_paths", [])
    claim.setdefault("created_at", time.time())
    claim.setdefault("notes", [])
    # Normalize the required fields even when a legacy sidecar supplied bad types.
    for key in ("candidate_id", "harness", "producer", "area_id", "hypothesis_id",
                "format_profile_id", "generator_id", "expected_bug_class", "expected_sink",
                "replay_status", "claim_trace", "coverage_snapshot_id", "reconciliation_status"):
        if not isinstance(claim.get(key), str):
            claim[key] = "unknown"
    for key in ("source_refs", "debug_evidence_paths", "source_mechanism_hypotheses",
                "reconciliation_evidence_paths", "notes"):
        if not isinstance(claim.get(key), list):
            claim[key] = []
    if not isinstance(claim.get("observed_manifestation"), dict):
        claim["observed_manifestation"] = {}
    if not isinstance(claim.get("input_size"), int) or isinstance(claim.get("input_size"), bool):
        claim["input_size"] = input_size
    if not isinstance(claim.get("created_at"), (int, float)) or isinstance(claim.get("created_at"), bool):
        claim["created_at"] = time.time()
    for key in ("replay_signature", "semantic_cluster"):
        if claim.get(key) is not None and not isinstance(claim.get(key), dict):
            claim[key] = None
    atomic_write_json(path, claim, schema="CandidateClaim")
    return claim


def update_claim(candidate: Path, claim: dict[str, Any], manifestation: dict[str, Any], status: str) -> dict[str, Any]:
    updated = dict(claim)
    updated.update(reconcile(manifestation, claim))
    updated["replay_status"] = status
    atomic_write_json(claim_path(candidate), updated, schema="CandidateClaim")
    return updated


def apply_source_review(candidate: Path, review: dict[str, Any], evidence_path: str = "") -> dict[str, Any]:
    """Atomically merge a validated source review into a candidate claim."""
    claim = load_json(claim_path(candidate), schema="CandidateClaim")
    if review["candidate_id"] != claim["candidate_id"]:
        raise SchemaError("source review candidate_id does not match claim")
    updated = dict(claim)
    updated["source_mechanism_hypotheses"] = list(review["source_mechanism_hypotheses"])
    updated["source_refs"] = list(review["source_refs"])
    updated["reconciliation_status"] = review["reconciliation_status"]
    if evidence_path:
        updated["reconciliation_evidence_paths"] = list(dict.fromkeys(
            [*updated.get("reconciliation_evidence_paths", []), evidence_path]
        ))
    atomic_write_json(claim_path(candidate), updated, schema="CandidateClaim")
    return updated


def semantic_cluster(
    manifestation: dict[str, Any],
    claim: dict[str, Any],
    reconciliation_status: str | None = None,
) -> dict[str, Any]:
    """Coarse steering identity (R-31). It de-prioritizes work; it never suppresses a PoV."""
    reconciliation = reconcile(manifestation, claim)
    hypotheses = reconciliation["source_mechanism_hypotheses"]
    mechanisms = sorted({
        str(item.get("mechanism") or item.get("bug_class") or "unknown") for item in hypotheses
    })
    source_refs = claim.get("source_refs", [])
    known = lambda value: "" if value in (None, "unknown") else str(value)
    payload = {
        "top_function": manifestation.get("faulting_function", ""),
        "call_path": list(manifestation.get("call_path", [])),
        "allocation_site": manifestation.get("allocation_site", ""),
        "lifetime_object": manifestation.get("free_site") or manifestation.get("memory_region", ""),
        "parser_state": known(claim.get("parser_state")),
        "input_structure": known(claim.get("format_profile_id")),
        "coverage_frontier": known(claim.get("area_id")),
        "source_area": str(source_refs[0]) if source_refs else "",
        "mechanisms": mechanisms,
        "reconciliation_status": reconciliation_status or reconciliation["reconciliation_status"],
    }
    digest = hashlib.sha256(repr(sorted(payload.items())).encode()).hexdigest()
    return {"digest": digest, **payload}
