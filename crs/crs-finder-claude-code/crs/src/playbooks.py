"""Deterministic, bounded retrieval of hypothesis-specific PoV guidance."""
from __future__ import annotations
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent / "playbooks"
_RULES = (
    ("heap-overflow", ("heap-buffer-overflow", "heap overflow")),
    ("stack-overflow", ("stack-buffer-overflow", "stack overflow")),
    ("global-overflow", ("global-buffer-overflow", "global overflow")),
    ("use-after-free", ("use-after-free", "uaf")),
    ("double-free", ("double-free",)),
    ("invalid-free", ("invalid-free", "bad-free")),
    ("integer-overflow", ("integer overflow", "undersized alloc", "allocation-copy")),
    ("signed-unsigned", ("signed", "unsigned", "conversion")),
    ("length-mismatch", ("length mismatch", "length-field", "input-length")),
    ("negative-size", ("negative size",)),
    ("memcpy-overlap", ("overlap",)),
    ("stateful-lifetime", ("stateful", "second-call", "ownership")),
)

def retrieve(area: dict, *, limit: int = 2) -> list[dict[str, str]]:
    """Return at most two small playbooks, never a global mega-prompt."""
    signals = " ".join(str(value) for value in
        (area.get("kind", ""), *area.get("signals", []), *area.get("functions", []))).lower()
    result = []
    for slug, terms in _RULES:
        if not any(term in signals for term in terms):
            continue
        path = _ROOT / f"{slug}.md"
        if path.is_file() and path.stat().st_size <= 2048:
            result.append({"kind": slug, "text": path.read_text()})
        if len(result) >= max(0, min(limit, 2)):
            break
    return result
