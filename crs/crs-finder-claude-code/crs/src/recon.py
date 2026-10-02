"""Bounded, reproducible boot reconnaissance for the supervised Finder.

Source scanning is always available. A fixed CodeQL call-site query enriches it when
an already-built local database exists; query failure never stops discovery.
"""
from __future__ import annotations

import csv
import hashlib
import io
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path

from crs.src.area_planner import _bounded_source_paths
from crs.src.schemas import atomic_write_json, load_json, validate_record
from crs.tools.common import CODEQL_DB_LOCAL

logger = logging.getLogger("crs.recon")
CALLS = {
    "input-length": re.compile(r"\b(?:read|recv|fread|getline|strlen)\s*\("),
    "allocation-copy": re.compile(r"\b(?:malloc|calloc|realloc|memcpy|memmove|strcpy|strncpy)\s*\("),
    "ownership": re.compile(r"\b(?:free|delete)\s*\(?"),
    "parser-dispatch": re.compile(r"\b(?:parse|decode|dispatch|handle|process)\w*\s*\("),
    "signed-conversion": re.compile(r"\b(?:unsigned|size_t|ssize_t|int(?:8|16|32|64)_t)\b.*(?:=|\()"),
}
QUERY = '''import cpp
from FunctionCall call
where call.getTarget().getName() in ["read", "recv", "fread", "getline",
  "malloc", "calloc", "realloc", "memcpy", "memmove", "strcpy", "strncpy", "free"]
select call, call.getTarget().getName()
'''
MAX_FINDINGS = 120


def _finding(kind: str, file: str, line: int, symbol: str, source: str,
             operation: str = "", reason: str = "") -> dict:
    key = f"{kind}:{file}:{line}:{symbol}:{source}"
    return validate_record("ReconFinding", {
        "id": hashlib.sha256(key.encode()).hexdigest()[:16],
        "kind": kind, "file": file, "line": line,
        "symbol": symbol, "source": source, "operation": operation,
        "reason": reason or f"{kind} operation selected by deterministic reconnaissance",
    })


_FUNCTION_DEFINITION = re.compile(
    r"^\s*(?:[A-Za-z_][A-Za-z_0-9\s*]*\s+)?([A-Za-z_][A-Za-z_0-9]*)\s*\([^;]*\)\s*\{"
)


def _enclosing_function(lines: list[str], index: int) -> str:
    """Best-effort enclosing C/C++ function, used only as scheduling provenance."""
    for candidate in reversed(lines[max(0, index - 120):index + 1]):
        match = _FUNCTION_DEFINITION.match(candidate)
        if match and match.group(1) not in {"if", "for", "while", "switch"}:
            return match.group(1)
    return ""


class ReconManager:
    def __init__(self, source_dir: Path, state_root: Path, build_id: str,
                 codeql_db: Path = CODEQL_DB_LOCAL):
        self.source_dir = source_dir.resolve()
        self.state_root = state_root
        self.build_id = build_id or "unknown"
        self.codeql_db = codeql_db
        self.cache = state_root / "recon.json"
        self.max_file_bytes = int(os.getenv("CRS_RECON_MAX_FILE_BYTES", "262144"))
        self.cache_hits = 0
        self.cache_misses = 0

    def _scan_source(self) -> list[dict]:
        findings: list[dict] = []
        for path in _bounded_source_paths(self.source_dir):
            if path.is_symlink():
                continue
            try:
                if path.stat().st_size > self.max_file_bytes:
                    continue
                lines = path.read_text(errors="replace").splitlines()
            except OSError:
                continue
            relative = str(path.relative_to(self.source_dir))
            for number, line in enumerate(lines, 1):
                for kind, pattern in CALLS.items():
                    match = pattern.search(line)
                    if match:
                        operation = match.group(0).strip()
                        symbol = _enclosing_function(lines, number - 1) or operation.rstrip("(").strip()
                        findings.append(_finding(kind, relative, number, symbol, "source",
                            operation=operation,
                            reason=f"source scan observed {operation} at {relative}:{number}"))
                        if len(findings) >= MAX_FINDINGS:
                            return findings
        return findings

    def _scan_codeql(self) -> list[dict]:
        if not (self.codeql_db / "codeql-database.yml").is_file():
            return []
        binary = shutil.which("codeql") or "/opt/codeql/codeql"
        if not Path(binary).is_file():
            return []
        query_dir = self.state_root / "fixed-query"
        query_dir.mkdir(parents=True, exist_ok=True)
        (query_dir / "qlpack.yml").write_text(
            'name: crs/fixed-recon\nversion: 0.0.1\ndependencies:\n  codeql/cpp-all: "*"\n'
        )
        query = query_dir / "calls.ql"
        query.write_text(QUERY)
        bqrs = query_dir / "calls.bqrs"
        try:
            subprocess.run([binary, "query", "run", f"--database={self.codeql_db}",
                            "--threads=2", f"--output={bqrs}", "--", str(query)],
                           check=True, capture_output=True, text=True, timeout=90)
            decoded = subprocess.run([binary, "bqrs", "decode", "--format=csv",
                                      "--entities=string,url", str(bqrs)],
                                     check=True, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("fixed CodeQL recon unavailable: %s", exc)
            return []
        findings = []
        for row in csv.reader(io.StringIO(decoded.stdout)):
            if len(row) < 2:
                continue
            location = next((value for value in row if "/src/" in value), "")
            match = re.search(r"/src/(.+?):(\d+)", location)
            if not match:
                continue
            file, line = match.group(1), int(match.group(2))
            symbol = row[-1]
            kind = next((name for name, pattern in CALLS.items() if pattern.search(symbol + "(")),
                        "allocation-copy")
            findings.append(_finding(kind, file, line, symbol, "codeql", operation=symbol,
                reason=f"fixed CodeQL call-site query observed {symbol} at {file}:{line}"))
            if len(findings) >= MAX_FINDINGS:
                break
        return findings

    def run(self) -> list[dict]:
        if self.cache.exists():
            try:
                cached = load_json(self.cache, schema="ReconSnapshot")
                if cached["build_id"] == self.build_id and cached["query_sha256"] == hashlib.sha256(QUERY.encode()).hexdigest():
                    self.cache_hits += 1
                    return cached["findings"]
            except (OSError, ValueError, TypeError):
                pass
        self.cache_misses += 1
        findings = self._scan_source() + self._scan_codeql()
        unique = {item["id"]: item for item in findings}
        result = list(unique.values())[:MAX_FINDINGS]
        atomic_write_json(self.cache, {"build_id": self.build_id,
                                          "query_sha256": hashlib.sha256(QUERY.encode()).hexdigest(),
                                          "findings": result}, schema="ReconSnapshot")
        return result
