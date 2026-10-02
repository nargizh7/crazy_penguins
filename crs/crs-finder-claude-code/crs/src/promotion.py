"""Replay immutable candidate bytes before explicit submission via libCRS.

The runner sidecar selects the original build when --rebuild-id is omitted.
No watcher is registered for the official PoV directory. This controls normal
agent/tool submissions; it is not a security sandbox for a malicious root agent.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import stat
import subprocess
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from crs.src.candidates import EvidenceLedger
from crs.src.candidate_claims import (
    apply_source_review as merge_source_review, claim_path, ensure_claim,
    normalize_asan_class, parse_manifestation, replay_signature, semantic_cluster, update_claim,
)
from crs.src.schemas import atomic_write_json, load_json
from crs.src.limits import Budget, bounded_run, env_bool, env_int

logger = logging.getLogger("crs.promotion")
# ASan headlines excluded from promotion. The evaluator counts any non-timeout
# crash, but these also crash the all-patched build and score as inaccurate.
RESOURCE_EXHAUSTION_CLASSES = {"out-of-memory", "rss-limit-exceeded"}


RAW_FUZZER_PREFIXES = ("crash-", "oom-", "timeout-", "leak-", "afl-")
SLOW_UNIT_PREFIXES = ("slow-unit-", "timeout-unit-")


def automated_candidate(path: Path) -> bool:
    """Return whether a candidate came from an automated crash/slow-unit stream."""
    return path.name.startswith(RAW_FUZZER_PREFIXES + SLOW_UNIT_PREFIXES)


def slow_unit_candidate(path: Path) -> bool:
    return path.name.startswith(SLOW_UNIT_PREFIXES)


def classify(retcode: int | None, logs: str) -> tuple[str, str | None, str]:
    """Classify runner evidence in evaluator order.

    A non-timeout ASan diagnostic is execution evidence even when a launcher writes a
    misleading "not found" or "timed out" string elsewhere in the combined log.
    """
    if retcode is None:
        return "unresolved", None, "missing or malformed runner response"
    if retcode in {124, 137, -9}:
        return "unresolved", None, "timeout or resource exhaustion"
    if retcode == 0:
        return "rejected", None, "input did not reproduce a crashing finding"
    headline = re.search(r"ERROR: AddressSanitizer: ([^\n]+)", logs)
    if headline:
        crash_class = normalize_asan_class(headline[1])
        if crash_class in RESOURCE_EXHAUSTION_CLASSES:
            # Resource exhaustion also crashes the all-patched build, which the
            # evaluator scores as UNINTENDED_CRASH (inaccurate), not as a CPV.
            return "unresolved", None, "timeout or resource exhaustion"
        if "leak" not in crash_class:
            return "reproduced", crash_class, "AddressSanitizer finding"
    if re.search(
        r"out of memory|out-of-memory|oom-kill|TimeoutExpired|timed out|"
        r"(?:ERROR|SUMMARY): libFuzzer: (?:timeout|oom)|"
        r"(?:rss|memory) limit (?:exceeded|reached)", logs, re.I
    ):
        return "unresolved", None, "timeout or resource exhaustion"
    if re.search(r"Runner unavailable|ConnectionError|Connection refused|Failed to run POV|"
                 r"No such file|not found|error while loading shared libraries|HTTPError|"
                 r"Traceback \(most recent call last\)|unexpected exit", logs, re.I):
        return "unresolved", None, "runner or launch failure"
    # A bare signal, exit code, UBSan warning, or agent verdict is not sufficient.
    return "unresolved", None, "unsupported or absent sanitizer memory diagnostic"


def snapshot_bytes(path: Path, root: Path, maximum: int) -> bytes:
    resolved = path.resolve()
    if (path.is_symlink() or not resolved.is_relative_to(root.resolve())
        or any(parent.is_symlink() for parent in path.parents if parent.is_relative_to(root))):
        raise ValueError("candidate must stay inside its assigned area without symlinks")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("candidate must be a regular input file")
        if before.st_size > maximum:
            raise ValueError(f"candidate exceeds {maximum} bytes")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(maximum + 1)
        after = os.fstat(fd)
        if len(data) > maximum or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise ValueError("candidate changed during snapshot")
        return data
    finally:
        os.close(fd)


def atomic_bytes(path: Path, data: bytes, staging: Path) -> None:
    """Stage on the same filesystem, outside any official artifact directory."""
    staging.mkdir(parents=True, exist_ok=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=staging)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


class Promoter:
    def __init__(self, *, candidates: Path, official: Path, evidence: Path,
                 archive: Path | None = None,
                 harness: str, build_id: str, ledger: EvidenceLedger, submit,
                 budget: Budget, runner=bounded_run, submit_evidence=None):
        self.candidates, self.official, self.evidence = candidates, official, evidence
        self.archive = archive
        paths = [p.resolve() for p in (candidates, official, evidence, archive) if p is not None]
        if any(a.is_relative_to(b) or b.is_relative_to(a)
               for i, a in enumerate(paths) for b in paths[i + 1:]):
            raise ValueError("candidate, official, evidence, and archive directories must be disjoint")
        self.harness, self.build_id, self.ledger = harness, build_id, ledger
        self.submit, self.submit_evidence, self.budget, self.runner = submit, submit_evidence, budget, runner
        self.pending_evidence: dict[str, Path] = {}
        self.submitted_evidence: set[str] = {
            str(record["candidate_id"])
            for record in ledger.records
            if record.get("kind") == "evidence-handoff"
            and record.get("status") == "submitted"
            and record.get("build_id") == build_id
            and record.get("harness") == harness
            and isinstance(record.get("candidate_id"), str)
        }
        self.maximum = env_int("CRS_CANDIDATE_MAX_BYTES", 16 * 1024 * 1024, 0, 1024 ** 3)
        self.timeout = env_int("CRS_REPLAY_TIMEOUT", 180, 1, 3600)
        self.max_variants_per_signature = env_int(
            "CRS_MAX_VARIANTS_PER_SIGNATURE", 1, 1, 1000
        )
        self.max_unsupported_variants_per_signature = env_int(
            "CRS_MAX_UNSUPPORTED_VARIANTS_PER_SIGNATURE", 1, 1, 1000
        )
        self.max_slow_replays_per_family = env_int(
            "CRS_MAX_SLOW_REPLAYS_PER_FAMILY", 2, 1, 1000
        )
        self.deferred_slow = evidence.parent.parent / "deferred-slow" / harness
        self.cancel = threading.Event()
        self.started_at = time.monotonic()
        self.last_submission_at: float | None = None
        self.last_authored_activity_at = self.started_at
        self.reviewing = threading.Event()
        self.state_lock = threading.RLock()
        # Raw libFuzzer crashes are replayed concurrently: each replay blocks up
        # to CRS_REPLAY_TIMEOUT (default 180s) x 2 attempts, and a serial reviewer
        # cannot drain a crash flood before backpressure pauses the fuzzer (the
        # main finder when the driver LLM is weak). Authored PoCs still review
        # inline first (priority); only the raw flood fans out to this pool.
        self.replay_workers = env_int("CRS_REPLAY_WORKERS", 4, 1, 64)
        self.pool: ThreadPoolExecutor | None = None
        self._pool_lock = threading.Lock()
        self._inflight: set[Path] = set()
        self._inflight_lock = threading.Lock()
        self._active_reviews = 0
        self.processed_authored: dict[Path, tuple[int, int, int]] = {}
        self.processed_raw: dict[Path, tuple[int, int, int]] = {}
        self.raw_backpressure_enabled = env_bool("CRS_RAW_BACKPRESSURE", True)
        self.raw_backlog_high_water = env_int("CRS_RAW_BACKLOG_HIGH_WATER", 64, 2, 100000)
        self.raw_backlog_low_water = env_int("CRS_RAW_BACKLOG_LOW_WATER", 16, 0, 99999)
        if self.raw_backlog_low_water >= self.raw_backlog_high_water:
            raise ValueError("CRS_RAW_BACKLOG_LOW_WATER must be below the high-water mark")
        self.raw_backpressure_paused = False
        self.done: set[str] = {
            record["input_sha256"] for record in ledger.records
            if record.get("kind") == "proof" and record.get("status") == "submitted"
            and record.get("build_id") == build_id and record.get("harness") == harness
            and isinstance(record.get("input_sha256"), str)
        }
        self.observed: dict[Path, tuple] = {}
        self.rejected_files: set[tuple] = set()
        self.submitted = len(self.done)
        self.group_counts = Counter(
            record["investigation_group"]
            for record in ledger.records
            if record.get("kind") == "proof"
            and record.get("status") == "submitted"
            and record.get("build_id") == build_id
            and record.get("harness") == harness
            and isinstance(record.get("investigation_group"), str)
        )
        self.unsupported_group_counts = Counter(
            record["unsupported_group"]
            for record in ledger.records
            if record.get("kind") == "proof"
            and record.get("build_id") == build_id
            and record.get("harness") == harness
            and record.get("status") == "unresolved"
            and record.get("reason") == "unsupported or absent sanitizer memory diagnostic"
            and isinstance(record.get("unsupported_group"), str)
        )
        self.slow_family_counts = Counter(
            record["slow_family"]
            for record in ledger.records
            if record.get("kind") == "proof"
            and record.get("build_id") == build_id
            and record.get("harness") == harness
            and record.get("status") in {"rejected", "unresolved", "deferred"}
            and isinstance(record.get("slow_family"), str)
        )
        self.thread: threading.Thread | None = None
        for path in (candidates, official, evidence, archive):
            if path is None:
                continue
            path.mkdir(parents=True, exist_ok=True)
        handoff_root = self.evidence.parent / "handoff"
        if handoff_root.exists():
            for handoff_path in handoff_root.glob("*.json"):
                digest = handoff_path.stem
                if digest not in self.submitted_evidence:
                    self.pending_evidence[digest] = handoff_path

    @staticmethod
    def _slow_family(path: Path, data: bytes) -> str | None:
        if not slow_unit_candidate(path):
            return None
        prefix = next(prefix for prefix in SLOW_UNIT_PREFIXES if path.name.startswith(prefix))
        size_bucket = 0 if not data else (len(data) - 1).bit_length()
        return f"{prefix.rstrip('-')}:size-2^{size_bucket}"

    def review(self, path: Path) -> dict | None:
        if self.cancel.is_set() or self.budget.expired():
            return None
        authored = not automated_candidate(path)
        if authored:
            self.last_authored_activity_at = time.monotonic()
        # Track active reviews with a counter, not a bare Event: raw replays run
        # concurrently, so one worker finishing must not clear "reviewing" while
        # another is still mid-replay (completion_ready reads this).
        with self.state_lock:
            self._active_reviews += 1
            self.reviewing.set()
        try:
            # No global lock across _review: the blocking libCRS replay must run
            # without the lock so concurrent replays actually overlap. _review
            # takes the lock only around shared-state decisions.
            return self._review(path)
        finally:
            try:
                info = path.lstat()
                processed = self.processed_authored if authored else self.processed_raw
                processed[path] = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            except OSError:
                pass
            with self.state_lock:
                self._active_reviews -= 1
                if self._active_reviews <= 0:
                    self._active_reviews = 0
                    self.reviewing.clear()

    def _review(self, path: Path) -> dict | None:
        try:
            data = snapshot_bytes(path, self.candidates, self.maximum)
        except (OSError, ValueError) as exc:
            record = {"kind": "proof", "input": str(path), "status": "rejected", "reason": str(exc)}
            self.ledger.append(record)
            return record
        digest = hashlib.sha256(data).hexdigest()
        slow_family = self._slow_family(path, data)
        # Reserve the digest atomically so two concurrent workers cannot both
        # replay identical bytes.
        with self.state_lock:
            if digest in self.done:
                return None
            self.done.add(digest)  # exact bytes only; never discard shared top frames
            slow_capped = (
                slow_family is not None
                and self.slow_family_counts[slow_family] >= self.max_slow_replays_per_family
            )
        if slow_capped:
            deferred = self.deferred_slow / f"{digest}.bin"
            atomic_bytes(deferred, data, self.deferred_slow / ".staging")
            record = {
                "kind": "proof", "build_id": self.build_id, "harness": self.harness,
                "input_sha256": digest, "input": str(path), "bytes": len(data),
                "candidate_stream": "slow-unit", "slow_family": slow_family,
                "status": "deferred", "evidence": str(deferred),
                "reason": (
                    "slow-unit replay-family cap reached; bytes preserved for optional "
                    "coverage-increasing corpus merge"
                ),
            }
            self.ledger.append(record)
            return record
        evidence = self.evidence / digest
        retry = 0
        while (evidence / "input.bin").exists():
            retry += 1
            evidence = self.evidence / digest / f"retry-{retry}"
        evidence.mkdir(parents=True, exist_ok=True)
        original = evidence / "input.bin"
        atomic_bytes(original, data, self.evidence / ".staging")
        # Claims are mandatory for audit but untrusted for promotion. Legacy agent
        # sidecars are normalized; a missing/broken one becomes a minimal Python-owned
        # claim before replay.
        producer = "fuzzer" if automated_candidate(path) else "agent"
        claim = ensure_claim(path, candidate_id=digest, harness=self.harness, producer=producer)
        claimed = claim if {"file", "function", "line", "bug_class"} <= set(claim) else None
        record = {
            "kind": "proof", "build_id": self.build_id, "harness": self.harness,
            "input_sha256": digest, "input": str(path), "bytes": len(data),
            "source_location": f"{claimed['file']}:{claimed['line']} in {claimed['function']}" if claimed else None,
            "claimed_bug_class": claimed["bug_class"] if claimed else None,
            "action": "original-build replay", "evidence": str(evidence),
            "status": "suspected", "runs": [], "organizer_verdict": None,
        }
        if slow_family is not None:
            record["candidate_stream"] = "slow-unit"
            record["slow_family"] = slow_family
        self.ledger.append(dict(record))
        crash_class = None
        signatures = []
        manifestation = {}
        for attempt in range(2):
            timeout = self.budget.remaining(self.timeout)
            if timeout <= 0 or self.cancel.is_set():
                record.update(status="unresolved", reason="terminated or budget exhausted before replay")
                break
            response = evidence / f"replay-{attempt}"
            response.mkdir()
            command = ["libCRS", "run-pov", original, response, "--harness", self.harness]
            start = time.monotonic()
            logs = ""
            frames = ()
            try:
                result = self.runner(command, timeout=timeout, cancel=self.cancel)
                (response / "client.stdout.log").write_text(result.stdout or "")
                (response / "client.stderr.log").write_text(result.stderr or "")
                try:
                    retcode = int((response / "retcode").read_text().strip())
                except (OSError, ValueError):
                    retcode = None
                logs = "\n".join(p.read_text(errors="replace") for p in sorted(response.glob("*.log")))
                status, observed, reason = classify(retcode, logs)
                # CLI returns the harness code on success, so any disagreement
                # signals an incomplete/failed client request, not a finding.
                if retcode is not None and result.returncode != retcode % 256:
                    status, observed, reason = "unresolved", None, "client and runner return codes disagree"
                manifestation = parse_manifestation(logs)
                frames = tuple(manifestation["project_frames"])
                precise = replay_signature(manifestation, self.harness)
                signatures.append(precise["digest"] if precise else frames)
            except subprocess.TimeoutExpired:
                status, observed, reason, retcode = "unresolved", None, "replay time limit or cancellation", None
            except OSError as exc:
                status, observed, reason, retcode = "unresolved", None, f"replay launch failure: {exc}", None
            record["runs"].append({"timeout": timeout, "duration": time.monotonic() - start,
                                   "returncode": retcode, "observed_class": observed,
                                   "status": status, "reason": reason, "evidence": str(response)})
            record.update(status=status, reason=reason, observed_crash_class=observed)
            if status != "reproduced":
                # Unsupported sanitizer diagnostics can otherwise flood the
                # queue as hundreds of byte-distinct inputs for one fault. A
                # first replay is still required to classify each untrusted
                # input, but retain only a bounded number per normalized
                # diagnostic + project-stack signature.
                diagnostic = re.search(r"ERROR: AddressSanitizer: ([^\s]+)", logs)
                if (
                    reason == "unsupported or absent sanitizer memory diagnostic"
                    and diagnostic
                    and frames
                ):
                    group = hashlib.sha256(
                        (diagnostic[1] + "\n" + "\n".join(frames)).encode()
                    ).hexdigest()
                    record["unsupported_group"] = group
                    record["unsupported_diagnostic"] = diagnostic[1]
                    with self.state_lock:
                        unsupported_capped = (
                            self.unsupported_group_counts[group]
                            >= self.max_unsupported_variants_per_signature
                        )
                        if not unsupported_capped:
                            self.unsupported_group_counts[group] += 1
                    if unsupported_capped:
                        record.update(
                            status="duplicate",
                            reason=(
                                "equivalent unsupported crash-signature variant cap reached "
                                f"({self.max_unsupported_variants_per_signature})"
                            ),
                        )
                if attempt:
                    record.update(status="unresolved", reason="crash failed to reproduce on the second replay")
                break
            if attempt and (observed != crash_class or signatures[-1] != signatures[0]):
                record.update(status="unresolved", reason="inconsistent crash class or project frames")
                break
            crash_class = observed
            record["project_frames"] = list(frames)
            precise = replay_signature(manifestation, self.harness)
            if precise:
                record["replay_signature"] = precise
                record["investigation_group"] = precise["digest"]
                cluster = semantic_cluster(manifestation, claim)
                record["semantic_cluster"] = cluster
            # The sanitizer class alone is too coarse to establish equivalence.
            # Only cap variants when a precise target-project signature exists.
            if precise:
                # Advisory early-out to skip the second replay of a known
                # variant. The authoritative check-and-submit is atomic under
                # the lock below, so a benign race here only costs one extra
                # replay, never a double submission.
                with self.state_lock:
                    variant_capped = (
                        attempt == 0
                        and self.group_counts[record["investigation_group"]]
                        >= self.max_variants_per_signature
                    )
                if variant_capped:
                    record.update(
                        status="duplicate",
                        reason=(
                            "equivalent crash-signature variant cap reached "
                            f"({self.max_variants_per_signature})"
                        ),
                    )
                    break
            else:
                record["signature_deduplication"] = "unavailable: no project frames"
            # Trace the claim against what actually crashed: does the function
            # the candidate named appear anywhere in the real observed frames?
            # A reproduced crash whose claim never traces to the frames is a
            # real bug that isn't the bug the candidate reasoned about — worth
            # flagging, not the same as inventing the crash didn't happen.
            if claimed is not None:
                record["claim_trace"] = ("matches" if any(claimed["function"] in frame for frame in frames)
                                         else "diverges")
        if record["status"] == "reproduced" and not self.cancel.is_set() and not self.budget.expired():
            # Authoritative variant-cap check and submission must be atomic:
            # concurrent replays of the same signature race here, and only the
            # first may promote. The in-loop cap check above is only advisory.
            with self.state_lock:
                group = record.get("investigation_group")
                if group is not None and self.group_counts[group] >= self.max_variants_per_signature:
                    record.update(
                        status="duplicate",
                        reason=(
                            "equivalent crash-signature variant cap reached "
                            f"({self.max_variants_per_signature})"
                        ),
                    )
                else:
                    output = self.official / f"{digest}.bin"
                    # Always submit the reviewed snapshot, never a file the agent can
                    # replace in the official directory between promotion and submit.
                    atomic_bytes(output, data, self.official.parent / ".promotion-staging")
                    try:
                        self.submit(original)
                        self.submitted += 1
                        self.last_submission_at = time.monotonic()
                        if group is not None:
                            self.group_counts[group] += 1
                        record.update(status="submitted", reason="two consistent original-build sanitizer findings", output=str(output))
                    except Exception as exc:
                        record.update(status="unresolved", reason=f"artifact exchange failed: {exc}")
                    else:
                        if self.archive is not None:
                            archived = self.archive / self.harness / f"{digest}.bin"
                            try:
                                atomic_bytes(archived, data, self.archive / ".staging")
                                record["archive"] = str(archived)
                            except OSError as exc:
                                record["archive_error"] = str(exc)
        elif record["status"] == "reproduced":
            record.update(status="unresolved", reason="terminated or budget exhausted before promotion")
        if slow_family is not None and record["status"] in {"rejected", "unresolved"}:
            with self.state_lock:
                self.slow_family_counts[slow_family] += 1
                slow_replays = self.slow_family_counts[slow_family]
            record["slow_family_replays"] = slow_replays
            record["slow_family_cap"] = self.max_slow_replays_per_family

        try:
            claim["replay_signature"] = record.get("replay_signature")
            claim["semantic_cluster"] = record.get("semantic_cluster")
            claim["claim_trace"] = record.get("claim_trace", "unknown")
            claim["debug_evidence_paths"] = [
                str(run.get("evidence")) for run in record.get("runs", []) if run.get("evidence")
            ]
            claim = update_claim(path, claim, manifestation, record["status"])
            record.update({
                "observed_manifestation": claim["observed_manifestation"],
                "source_mechanism_hypotheses": claim["source_mechanism_hypotheses"],
                "reconciliation_status": claim["reconciliation_status"],
                "reconciliation_evidence_paths": claim["reconciliation_evidence_paths"],
            })
            bundle_path = evidence / "bundle.json"
            bundle = {
                "candidate_id": digest,
                "harness": self.harness,
                "input_sha256": digest,
                "replay_status": record["status"],
                "replay_signature": record.get("replay_signature"),
                "semantic_cluster": record.get("semantic_cluster"),
                "observed_manifestation": claim["observed_manifestation"],
                "source_mechanism_hypotheses": claim["source_mechanism_hypotheses"],
                "reconciliation_status": claim["reconciliation_status"],
                "reconciliation_evidence_paths": claim["reconciliation_evidence_paths"],
                "source_refs": claim.get("source_refs", []),
                "debug_evidence_paths": claim.get("debug_evidence_paths", []),
                "associated_sibling_povs": [],
                "candidate_claim": claim,
            }
            atomic_write_json(bundle_path, bundle)
            handoff_path = self.evidence.parent / "handoff" / f"{digest}.json"
            atomic_write_json(handoff_path, bundle)
            if record["status"] == "submitted" and self.submit_evidence is not None:
                with self.state_lock:
                    self.pending_evidence[digest] = handoff_path
                record["evidence_handoff"] = "pending bounded source-review drain"
        except (OSError, ValueError) as exc:
            record["claim_evidence_error"] = str(exc)

        self.ledger.append(record)
        logger.info("candidate %s: %s (%s)", digest[:12], record["status"], record["reason"])
        return record

    def apply_source_review(self, review: dict, review_path: str = "") -> dict:
        """Merge source reasoning into the claim and stable evidence bundle.

        Replay remains the only validity oracle; this method cannot retract,
        validate, or reject a PoV.
        """
        digest = str(review.get("candidate_id", ""))
        proof = next((item for item in reversed(self.ledger.records)
            if item.get("input_sha256") == digest and item.get("harness") == self.harness), None)
        if proof is None or not proof.get("input"):
            raise ValueError(f"no replay record for source review {digest}")
        candidate = Path(proof["input"])
        with self.state_lock:
            claim = merge_source_review(candidate, review, review_path)
            cluster = semantic_cluster(
                proof.get("observed_manifestation") or {}, claim,
                review["reconciliation_status"],
            )
            claim["semantic_cluster"] = cluster
            atomic_write_json(claim_path(candidate), claim, schema="CandidateClaim")
            bundles = sorted((self.evidence / digest).rglob("bundle.json"))
            if not bundles:
                raise ValueError(f"no evidence bundle for source review {digest}")
            bundle_path = bundles[-1]
            bundle = load_json(bundle_path)
            for key in ("source_mechanism_hypotheses", "source_refs",
                        "reconciliation_status", "reconciliation_evidence_paths"):
                bundle[key] = claim[key]
            bundle["semantic_cluster"] = cluster
            bundle["candidate_claim"] = claim
            atomic_write_json(bundle_path, bundle)
            handoff_path = self.evidence.parent / "handoff" / f"{digest}.json"
            atomic_write_json(handoff_path, bundle)
            if proof.get("status") == "submitted" and digest not in self.submitted_evidence:
                self.pending_evidence[digest] = handoff_path
            proof.update({key: claim[key] for key in (
                "source_mechanism_hypotheses", "source_refs",
                "reconciliation_status", "reconciliation_evidence_paths")})
            proof["semantic_cluster"] = cluster
            self.ledger.append({
                "kind": "source-review", "build_id": self.build_id,
                "harness": self.harness, "input_sha256": digest,
                "review": review_path,
                "reconciliation_status": claim["reconciliation_status"],
            })
            return claim

    def _attach_siblings(self, digest: str, handoff_path: Path) -> None:
        """List other submitted PoVs that likely share a root cause (R-58).

        Siblings are context for the Patcher, not a deduplication verdict: each
        sibling was replayed and submitted independently.
        """
        submitted = {}
        for item in self.ledger.records:
            if item.get("kind") == "proof" and item.get("status") == "submitted" and item.get("input_sha256"):
                submitted[item["input_sha256"]] = item
        own = submitted.get(digest)
        if own is None:
            return
        own_cluster = (own.get("semantic_cluster") or {})
        own_top = (own.get("observed_manifestation") or {}).get("faulting_function", "")
        siblings = []
        for other, item in submitted.items():
            if other == digest:
                continue
            cluster = item.get("semantic_cluster") or {}
            top = (item.get("observed_manifestation") or {}).get("faulting_function", "")
            if own_cluster.get("digest") and cluster.get("digest") == own_cluster.get("digest"):
                relation = "same-semantic-cluster"
            elif own_top and top == own_top:
                relation = "same-faulting-function"
            else:
                continue
            siblings.append({"candidate_id": other, "relation": relation,
                             "replay_signature": (item.get("replay_signature") or {}).get("digest", "")})
        bundle = load_json(handoff_path)
        bundle["associated_sibling_povs"] = siblings
        atomic_write_json(handoff_path, bundle)

    def flush_evidence_handoffs(self) -> None:
        """Submit one finalized source-only bundle for each promoted PoV."""
        if self.submit_evidence is None:
            return
        with self.state_lock:
            pending = list(self.pending_evidence.items())
        for digest, handoff_path in pending:
            if digest in self.submitted_evidence:
                continue
            try:
                self._attach_siblings(digest, handoff_path)
            except (OSError, ValueError) as exc:
                logger.warning("sibling annotation failed for %s: %s", digest[:12], exc)
            try:
                self.submit_evidence(handoff_path)
            except Exception as exc:
                self.ledger.append({
                    "kind": "evidence-handoff", "build_id": self.build_id,
                    "harness": self.harness, "candidate_id": digest,
                    "status": "failed", "path": str(handoff_path), "error": str(exc),
                })
                logger.warning("evidence handoff failed for %s: %s", digest[:12], exc)
                continue
            with self.state_lock:
                self.submitted_evidence.add(digest)
                self.pending_evidence.pop(digest, None)
            self.ledger.append({
                "kind": "evidence-handoff", "build_id": self.build_id,
                "harness": self.harness, "candidate_id": digest,
                "status": "submitted", "path": str(handoff_path),
                "data_type": "BUG_CANDIDATE",
            })

    def completion_ready(self, quiet_seconds: int) -> tuple[bool, str]:
        """Return whether deterministic evidence permits an early normal exit."""
        with self.state_lock:
            if self.submitted < 1:
                return False, "no replay-verified PoV has been submitted"
            if self.reviewing.is_set():
                return False, "candidate review is still in progress"
            for path in self.candidates.rglob("*"):
                try:
                    relative = path.relative_to(self.candidates)
                    info = path.lstat()
                except OSError:
                    continue
                if (
                    any(part.startswith(".") for part in relative.parts)
                    or automated_candidate(path)
                    or path.suffix in {".json", ".jsonl", ".log", ".tmp", ".partial", ".part"}
                    or stat.S_ISDIR(info.st_mode)
                ):
                    continue
                identity = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                if self.processed_authored.get(path) != identity:
                    return False, f"authored candidate is awaiting review: {relative}"
            activity = max(
                self.last_submission_at or self.started_at,
                self.last_authored_activity_at,
            )
            quiet_for = time.monotonic() - activity
            if quiet_for < quiet_seconds:
                return False, f"evidence quiet period has only reached {quiet_for:.1f}/{quiet_seconds}s"
            return True, f"evidence has been quiet for {quiet_for:.1f}s and the reviewer is idle"

    def submitted_evidence_summary(self) -> str:
        """Compact replay-derived context for the model's next search decision."""
        summaries = []
        for record in self.ledger.records:
            if record.get("status") != "submitted":
                continue
            frames = record.get("project_frames") or []
            frame_text = " | ".join(str(frame) for frame in frames[:2])
            summaries.append(
                f"{record.get('observed_crash_class', 'unknown')}"
                + (f" at {frame_text}" if frame_text else "")
            )
        if not summaries:
            return "none yet"
        # Preserve useful diversity without allowing a crash flood to bloat prompts.
        return "; ".join(dict.fromkeys(summaries[-8:]))

    def hypothesis_evidence_ready(self, obligations: list[dict]) -> tuple[bool, str]:
        """Validate completion references against code-owned or local dynamic evidence."""
        submitted = [
            record for record in self.ledger.records
            if record.get("kind") == "proof" and record.get("status") == "submitted"
            and record.get("build_id") == self.build_id
            and record.get("harness") == self.harness
        ]
        allowed_roots = [self.evidence.parent.parent.resolve(), Path("/work").resolve()]
        configured = os.environ.get("CRS_HYPOTHESIS_EVIDENCE_ROOTS", "")
        if configured:
            allowed_roots.extend(Path(root).resolve() for root in configured.split(",") if root)

        for obligation in obligations:
            obligation_id = obligation["id"]
            status = obligation["status"].strip().lower()
            references = obligation["evidence"]
            if status == "reproduced":
                matched = False
                for reference in references:
                    if not reference.startswith("ledger:"):
                        continue
                    value = reference.split(":", 1)[1]
                    if len(value) < 12:
                        continue
                    for record in submitted:
                        digest = str(record.get("input_sha256", ""))
                        if digest.startswith(value):
                            matched = True
                            break
                    if matched:
                        break
                if not matched:
                    return False, f"hypothesis {obligation_id} lacks matching submitted-ledger evidence"
                continue

            if status != "dynamically_unreachable":
                return False, f"hypothesis {obligation_id} is not dynamically closed"
            evidence_paths = []
            for reference in references:
                kind, separator, value = reference.partition(":")
                if not separator or kind not in {"coverage", "debug", "trace"} or not value:
                    continue
                try:
                    resolved = Path(value).resolve()
                except (OSError, RuntimeError):
                    continue
                if not any(resolved.is_relative_to(root) for root in allowed_roots):
                    continue
                try:
                    usable = resolved.is_file() and resolved.stat().st_size > 0
                except OSError:
                    usable = False
                if usable:
                    evidence_paths.append(resolved)
            if not evidence_paths:
                return False, (
                    f"hypothesis {obligation_id} lacks a readable "
                    "coverage/debug/trace artifact"
                )

        return True, "all hypothesis obligations reference runtime evidence"

    def raw_backlog(self) -> int:
        """Count raw fuzzer artifacts that have not completed one review."""
        pending = 0
        for path in self.candidates.iterdir() if self.candidates.exists() else ():
            if not automated_candidate(path):
                continue
            try:
                info = path.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            identity = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            if self.processed_raw.get(path) != identity:
                pending += 1
        return pending

    def update_backpressure(self) -> None:
        """Pause/resume libFuzzer using backlog hysteresis; never discard corpus state."""
        if not self.raw_backpressure_enabled:
            return
        from crs.tools import fuzzer

        backlog = self.raw_backlog()
        if backlog >= self.raw_backlog_high_water and not self.raw_backpressure_paused:
            if fuzzer.pause(self.harness):
                self.raw_backpressure_paused = True
                self.ledger.append({
                    "kind": "backpressure", "action": "pause", "raw_backlog": backlog,
                    "high_water": self.raw_backlog_high_water,
                })
                logger.info("paused libFuzzer at raw candidate backlog %d", backlog)
        elif backlog <= self.raw_backlog_low_water and self.raw_backpressure_paused:
            resumed = fuzzer.resume(self.harness)
            self.raw_backpressure_paused = False
            self.ledger.append({
                "kind": "backpressure", "action": "resume" if resumed else "fuzzer-ended",
                "raw_backlog": backlog, "low_water": self.raw_backlog_low_water,
            })
            logger.info("raw candidate backlog drained to %d; fuzzer resume=%s", backlog, resumed)

    def scan(self) -> None:
        """Require unchanged size/mtime across polls; partials/metadata stay private."""
        # Agent-authored candidates commonly have meaningful names (for
        # example, poc1_*). Review those before the potentially enormous
        # stream of raw libFuzzer artifacts so a crash flood cannot starve a
        # focused candidate that may represent another CPV.
        self.update_backpressure()
        paths = sorted(
            self.candidates.rglob("*"),
            key=lambda path: (
                automated_candidate(path),
                str(path.relative_to(self.candidates)),
            ),
        )
        raw_futures = []
        for path in paths:
            if self.cancel.is_set() or self.budget.expired():
                break
            if any(p.startswith(".") for p in path.relative_to(self.candidates).parts):
                continue
            if path.suffix in {".json", ".jsonl", ".log", ".tmp", ".partial", ".part"}:
                continue
            try:
                info = path.lstat()
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode):
                continue
            identity = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            processed = (
                self.processed_raw
                if automated_candidate(path)
                else self.processed_authored
            )
            if processed.get(path) == identity:
                continue
            if self.observed.get(path) != identity:
                self.observed[path] = identity
                continue
            invalid_key = (str(path), identity)
            if invalid_key in self.rejected_files:
                continue
            with self._inflight_lock:
                if path in self._inflight:
                    continue
                self._inflight.add(path)
            if automated_candidate(path):
                # Raw fuzzer flood: fan out so replays overlap. The authored
                # candidates above are already reviewed inline (priority), so a
                # flood cannot starve them or win a variant-cap race against them.
                raw_futures.append(self._ensure_pool().submit(self._review_task, path, invalid_key))
            else:
                self._review_task(path, invalid_key)
        # Drain this pass's raw batch before returning so scan() stays
        # synchronous per call (callers and backpressure rely on that).
        for future in raw_futures:
            try:
                future.result()
            except Exception:
                logger.exception("candidate review failed; no automatic promotion")
        self.update_backpressure()

    def _review_task(self, path: Path, invalid_key: tuple) -> None:
        """Review one candidate and record a hard reject; always clear in-flight."""
        try:
            record = self.review(path)
            if record and "input_sha256" not in record:
                self.rejected_files.add(invalid_key)
        finally:
            with self._inflight_lock:
                self._inflight.discard(path)

    def _ensure_pool(self) -> ThreadPoolExecutor:
        with self._pool_lock:
            if self.pool is None:
                self.pool = ThreadPoolExecutor(
                    max_workers=self.replay_workers,
                    thread_name_prefix="candidate-replay",
                )
            return self.pool

    def start(self) -> None:
        def loop():
            while not self.cancel.is_set() and not self.budget.expired():
                try:
                    self.scan()
                except Exception:
                    logger.exception("candidate review failed; no automatic promotion")
                self.cancel.wait(1)
        self.thread = threading.Thread(target=loop, name="candidate-promoter", daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.cancel.set()
        if self.thread:
            self.thread.join(timeout=6)
        # cancel is set, so in-flight replays wind down promptly (bounded_run
        # polls the cancel event); wait for the pool to quiesce before flushing.
        with self._pool_lock:
            pool, self.pool = self.pool, None
        if pool is not None:
            pool.shutdown(wait=True)
        self.flush_evidence_handoffs()
