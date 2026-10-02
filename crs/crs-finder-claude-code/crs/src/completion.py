"""Evidence-gated, benchmark-independent Finder completion requests."""
from __future__ import annotations

import json
from dataclasses import dataclass

from crs.src.limits import env_bool, env_int


FORMAT = (
    "INVESTIGATION_COMPLETE\n"
    '{"reviewed_paths":["path or function"],'
    '"finding_families":["semantic path containing a submitted finding"],'
    '"orthogonal_follow_up_families":["different semantic path reviewed afterward"],'
    '"hypothesis_obligations":[{"id":"H1","location":"file:function",'
    '"risk":"memory-safety risk","status":"reproduced",'
    '"evidence":["ledger:<submitted-sha256>"]}],'
    '"open_hypotheses":[],"uncovered_paths":[],"independent_follow_up_passes":1}'
)


def _families(claim: dict, key: str) -> set[str] | None:
    values = claim.get(key)
    if not isinstance(values, list) or not values:
        return None
    normalized = {
        " ".join(value.lower().split())
        for value in values
        if isinstance(value, str) and value.strip()
    }
    return normalized if len(normalized) == len(values) else None


def _obligations(claim: dict) -> tuple[list[dict] | None, str]:
    values = claim.get("hypothesis_obligations")
    if not isinstance(values, list) or not values:
        return None, "hypothesis_obligations must contain at least one obligation"
    seen = set()
    normalized = []
    for item in values:
        if not isinstance(item, dict):
            return None, "every hypothesis obligation must be an object"
        required = {"id", "location", "risk", "status", "evidence"}
        if set(item) != required:
            return None, (
                "hypothesis obligations must contain exactly "
                "id, location, risk, status, evidence"
            )
        if not all(isinstance(item[key], str) and item[key].strip()
                   for key in ("id", "location", "risk", "status")):
            return None, "hypothesis obligation text fields must be non-empty strings"
        obligation_id = item["id"].strip()
        if obligation_id in seen:
            return None, f"duplicate hypothesis obligation id: {obligation_id}"
        seen.add(obligation_id)
        status = item["status"].strip().lower()
        if status not in {"reproduced", "dynamically_unreachable", "budget_exhausted"}:
            return None, (
                f"hypothesis {obligation_id} has unsupported status {status!r}; "
                "static dismissal/untriggerable is not a closed state"
            )
        evidence = item["evidence"]
        if not isinstance(evidence, list) or not evidence or not all(
            isinstance(reference, str) and reference.strip() for reference in evidence
        ):
            return None, f"hypothesis {obligation_id} must cite non-empty evidence references"
        if status == "budget_exhausted":
            return None, (
                f"hypothesis {obligation_id} is budget-exhausted, not dynamically closed; "
                "continue until the controller ends the run"
            )
        normalized.append({**item, "id": obligation_id, "status": status})
    return normalized, "hypothesis obligations are structurally closed"


def parse_claim(text: str) -> dict | None:
    """Return the strict two-line completion object, or None when malformed."""
    lines = (text or "").strip().splitlines()
    if len(lines) != 2 or lines[0].strip().upper() != "INVESTIGATION_COMPLETE":
        return None
    try:
        claim = json.loads(lines[1])
    except (TypeError, json.JSONDecodeError):
        return None
    return claim if isinstance(claim, dict) else None


def validate_claim(
    text: str, minimum_extra_passes: int, minimum_orthogonal_families: int
) -> tuple[bool, str]:
    """Validate the model's completion claim; runtime evidence is checked separately."""
    lines = (text or "").strip().splitlines()
    if not lines or lines[0].strip().upper() != "INVESTIGATION_COMPLETE":
        return False, "completion marker was not the first line"
    claim = parse_claim(text)
    if claim is None:
        return False, "completion marker must be followed by exactly one valid JSON object line"
    reviewed = claim.get("reviewed_paths")
    open_hypotheses = claim.get("open_hypotheses")
    uncovered = claim.get("uncovered_paths")
    passes = claim.get("independent_follow_up_passes")
    if not isinstance(reviewed, list) or not reviewed or not all(
        isinstance(item, str) and item.strip() for item in reviewed
    ):
        return False, "reviewed_paths must contain at least one reviewed path"
    if open_hypotheses != []:
        return False, "open_hypotheses is not empty"
    if uncovered != []:
        return False, "uncovered_paths is not empty"
    if not isinstance(passes, int) or isinstance(passes, bool) or passes < minimum_extra_passes:
        return False, f"fewer than {minimum_extra_passes} independent follow-up passes"
    finding_families = _families(claim, "finding_families")
    follow_up_families = _families(claim, "orthogonal_follow_up_families")
    if finding_families is None:
        return False, "finding_families must name at least one semantic path family"
    if follow_up_families is None or len(follow_up_families) < minimum_orthogonal_families:
        return False, (
            "orthogonal_follow_up_families must name at least "
            f"{minimum_orthogonal_families} semantic path family/families"
        )
    if finding_families & follow_up_families:
        return False, "finding and orthogonal follow-up families overlap"
    obligations, obligation_reason = _obligations(claim)
    if obligations is None:
        return False, obligation_reason
    return True, "structured completion claim accepted"


@dataclass
class CompletionGate:
    promoter: object
    enabled: bool
    quiet_seconds: int
    minimum_extra_passes: int
    minimum_orthogonal_families: int
    drain_seconds: int
    accepted: bool = False
    reason: str = "completion has not been requested"

    @classmethod
    def from_env(cls, promoter):
        return cls(
            promoter=promoter,
            enabled=env_bool("CRS_EARLY_COMPLETION", True),
            quiet_seconds=env_int("CRS_COMPLETION_QUIET_SECONDS", 120, 0, 3600),
            minimum_extra_passes=env_int("CRS_COMPLETION_MIN_EXTRA_PASSES", 1, 1, 10),
            minimum_orthogonal_families=env_int(
                "CRS_COMPLETION_MIN_ORTHOGONAL_FAMILIES", 1, 1, 20
            ),
            drain_seconds=env_int("CRS_COMPLETION_DRAIN_SECONDS", 30, 0, 300),
        )

    def __call__(self, result, _round_num: int) -> bool:
        if not self.enabled:
            self.reason = "early completion is disabled"
            return False
        valid, reason = validate_claim(
            result.text or "",
            self.minimum_extra_passes,
            self.minimum_orthogonal_families,
        )
        if not valid:
            self.reason = reason
            return False
        claim = parse_claim(result.text or "")
        evidence_ready = getattr(self.promoter, "hypothesis_evidence_ready", None)
        if claim is None or evidence_ready is None:
            self.reason = "runtime hypothesis-evidence validation is unavailable"
            return False
        ready, reason = evidence_ready(claim["hypothesis_obligations"])
        if not ready:
            self.reason = reason
            return False
        ready, reason = self.promoter.completion_ready(self.quiet_seconds)
        self.reason = reason
        self.accepted = ready
        return ready

    def instructions(self) -> str:
        evidence = self.promoter.submitted_evidence_summary()
        return (
            "After every confirmed distinct crash signature, perform at least "
            f"{self.minimum_extra_passes} independent follow-up search pass(es) covering at "
            f"least {self.minimum_orthogonal_families} different semantic path family/families. "
            "A semantic family is a dispatcher branch, parser/decoder route, operation category, "
            "or independently reached subsystem. A different input or later crash frame caused "
            "by the same corrupted state is still the same family. After a submission, inspect "
            "an uncovered sibling family before developing another exploit chain in the finding "
            "family. Do not stop merely because one finding was submitted. When no concrete "
            "hypothesis or reachable path remains, request "
            "completion using exactly these two lines (valid JSON on the second line):\n"
            f"{FORMAT}\n"
            "Before requesting completion, enumerate every high-risk diff-derived or "
            "source-derived memory-safety hypothesis in hypothesis_obligations. A hypothesis "
            "may close only as reproduced with `ledger:<submitted-sha256>` evidence, or as "
            "dynamically_unreachable with `coverage:/absolute/report/path`, "
            "`debug:/absolute/evidence/path`, or `trace:/absolute/evidence/path`. Static "
            "reasoning such as difficult, unlikely, cryptographically complex, or not "
            "triggerable is not reachability evidence. Keep such a hypothesis open and build "
            "a state-preserving seed or trace it dynamically. `budget_exhausted` records an "
            "honest unresolved hypothesis but cannot trigger early completion. "
            "Keep obligation IDs stable across rounds.\n"
            "Python will independently require submitted replay evidence, an idle reviewer, "
            f"and {self.quiet_seconds}s without a new distinct submission or authored candidate.\n"
            f"Current submitted runtime evidence (not CPV identities): {evidence}"
        )
