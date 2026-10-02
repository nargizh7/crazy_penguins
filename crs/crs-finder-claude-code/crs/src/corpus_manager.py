"""Canonical corpus ingestion owned by the supervised controller."""
from __future__ import annotations
import hashlib
import json
import os
import logging
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from crs.src.schemas import atomic_write_json
from crs.tools import afl, fuzzer
from crs.tools.common import corpus_dir, require_harness, resolve_build_dir

# libFuzzer names the artifact after what happened to the input it was running.
_ARTIFACT_KINDS = {"crash": "crash", "leak": "crash", "timeout": "deferred", "oom": "deferred",
    "slow-unit": "deferred"}


def _harness_binary(harness: str) -> Path:
    return Path(require_harness(resolve_build_dir("asan", None), harness))

logger=logging.getLogger("crs.corpus")

class CorpusManager:
    def __init__(self,harness:str,state_dir:Path,use_afl:bool=False,candidates:Path|None=None):
        self.harness=harness; self.state_dir=state_dir; self.use_afl=use_afl; self.candidates=candidates
        self.deferred=state_dir/"corpus-deferred"; self.screen_timeout=25
        self.pending=state_dir/"corpus-pending"; self.pending.mkdir(parents=True,exist_ok=True)
        self.events=state_dir/"corpus-events"; self.events.mkdir(parents=True,exist_ok=True); self.last_flush_error=None
        self.offline_selected=0;self.offline_staged=0

    def _stage(self,path:Path,source:str)->Path|None:
        try: data=path.read_bytes()
        except OSError: return None
        if not data: return None
        digest=hashlib.sha256(data).hexdigest(); out=self.pending/digest
        created=not out.exists()
        if created: out.write_bytes(data)
        atomic_write_json(self.events/f"{time.time_ns()}-{digest[:12]}.json",{
            "timestamp":time.time(),"source":source,"path":str(path),
            "outcome":"pending","coverage_increased":False},schema="CorpusEvent")
        return out if created else None

    def import_boot_seeds(self,seeds:list[Path])->int:
        return sum(self._stage(p,"boot") is not None for p in seeds)
    def import_worker_seeds(self,paths:list[Path])->int:
        return sum(self._stage(p,"worker") is not None for p in paths)
    def import_generator_outputs(self,paths:list[Path])->int:
        return sum(self._stage(p,"generator") is not None for p in paths)
    def import_failed_pov_attempt(self,path:Path)->bool:
        return self._stage(path,"failed-pov") is not None
    def infer_format_hint(self) -> str:
        name=self.harness.lower()
        for hint,terms in (("json",("json","jackson")),("xml",("xml","exif")),
                ("network-protocols",("http","nginx","curl","mongoose","ssh","socket"))):
            if any(term in name for term in terms):return hint
        return ""

    def import_offline_corpus(self, root: Path | None = None, *, format_hint: str = "") -> int:
        """Stage only small, licensed, harness/format-matched catalogue entries.

        The normal coverage merge in flush_pending decides what is retained.
        No remote download or implicit scan of private benchmark targets occurs.
        """
        root = root or Path(os.environ.get("CRS_OFFLINE_CORPUS_DIR", str(Path(__file__).resolve().parents[2]/"corpora")))
        format_hint = format_hint or self.infer_format_hint()
        manifest = root / "catalog.json"
        if root.is_symlink() or manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 65536:
            return 0
        try:
            entries = json.loads(manifest.read_text())
        except (OSError, ValueError):
            return 0
        if not isinstance(entries, list):
            return 0
        allowed = {"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC0-1.0"}
        count = 0
        selected = 0
        total = 0
        for item in entries[:128]:
            if not isinstance(item, dict) or item.get("license") not in allowed:
                continue
            required={"source","format","size","coverage_achieved","minimized","last_benchmark_helped"}
            if not required.issubset(item) or not isinstance(item.get("minimized"),bool):
                continue
            if item.get("harness") not in {self.harness, "*"}:
                continue
            if not format_hint or item.get("format") not in {format_hint, "*"}:
                continue
            selected += 1
            relative = item.get("path")
            if not isinstance(relative, str) or not relative or Path(relative).is_absolute() or ".." in Path(relative).parts:
                continue
            path = root / relative
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
                continue
            try:
                if path.stat().st_size > 65536 or total + path.stat().st_size > 1048576:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            digest = item.get("sha256")
            if not isinstance(digest, str) or hashlib.sha256(data).hexdigest() != digest:
                continue
            if self._stage(path, f"offline:{item['license']}") is not None:
                count += 1
                total += len(data)
            if count >= 32:
                break
        self.offline_selected=selected;self.offline_staged=count
        atomic_write_json(self.state_dir/"offline-corpus-selection.json",
            {"format_hint":format_hint,"selected":selected,"staged":count,"catalog":str(manifest)},
            schema="OfflineCorpusSelection")
        logger.info("offline corpus selected=%d staged=%d format=%s",selected,count,format_hint)
        return count

    def record_offline_retained(self, retained:int) -> None:
        atomic_write_json(self.state_dir/"offline-corpus-selection.json",
            {"format_hint":self.infer_format_hint(),"selected":self.offline_selected,
             "staged":self.offline_staged,"retained":max(0,int(retained)),
             "catalog":str(Path(__file__).resolve().parents[2]/"corpora"/"catalog.json")},
            schema="OfflineCorpusSelection")
        logger.info("offline corpus selected=%d retained=%d",self.offline_selected,max(0,int(retained)))

    def screen_pending(self, files: list[Path]) -> list[Path]:
        """Run pending inputs once; crashes go to the replay gate, never into a merge.

        libFuzzer's -merge=1 is crash-resistant: it silently skips an input that
        crashes. Screening first keeps a crashing generator/worker input as a
        candidate (R-01/R-23/R-40) and parks slow or OOM inputs as deferred.
        """
        if self.candidates is None or not files:
            return files
        try:
            binary = _harness_binary(self.harness)
        except BaseException as exc:
            logger.warning("crash screening unavailable: %s", exc)
            return files
        remaining = list(files)
        for _ in range(16):  # bounded: each round removes the input that stopped the run
            if not remaining:
                break
            with tempfile.TemporaryDirectory(dir=self.state_dir) as scratch:
                command = [str(binary), f"-artifact_prefix={scratch}/", f"-timeout={self.screen_timeout}",
                    "-rss_limit_mb=2560", "-detect_leaks=0", *map(str, remaining)]
                try:
                    result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        stdin=subprocess.DEVNULL, timeout=min(900, 60 + self.screen_timeout * len(remaining)))
                except (subprocess.TimeoutExpired, OSError) as exc:
                    logger.warning("crash screening unavailable (%s); merge decides the batch", exc)
                    return remaining
                if result.returncode == 0:
                    return remaining
                artifacts = [path for path in Path(scratch).iterdir() if path.is_file()]
                if not artifacts:
                    return remaining  # a launch failure, not an input verdict
                for artifact in artifacts:
                    kind = next((value for prefix, value in _ARTIFACT_KINDS.items()
                        if artifact.name.startswith(prefix + "-")), "crash")
                    data = artifact.read_bytes()
                    digest = hashlib.sha256(data).hexdigest()
                    self._route_screened(data, digest, kind)
                    remaining = [path for path in remaining if path.name != digest]
        return remaining

    def _route_screened(self, data: bytes, digest: str, kind: str) -> None:
        if kind == "crash":
            self.candidates.mkdir(parents=True, exist_ok=True)
            target = self.candidates / f"crash-screened-{digest}"
            partial = self.candidates / f".crash-screened-{digest}.partial"
        else:
            self.deferred.mkdir(parents=True, exist_ok=True)
            target = self.deferred / digest
            partial = self.deferred / f".{digest}.partial"
        if not target.exists():
            partial.write_bytes(data); os.replace(partial, target)
        (self.pending / digest).unlink(missing_ok=True)
        atomic_write_json(self.events/f"{time.time_ns()}-{digest[:12]}.json",{
            "timestamp":time.time(),"source":"screen","path":str(target),
            "outcome":"candidate" if kind == "crash" else "deferred",
            "coverage_increased":False},schema="CorpusEvent")

    def flush_pending(self)->int:
        self.last_flush_error=None
        files=[p for p in self.pending.iterdir() if p.is_file()]
        if not files:return 0
        files=self.screen_pending(files)
        if not files:return 0
        before=sum(1 for p in corpus_dir(self.harness).iterdir() if p.is_file()) if corpus_dir(self.harness).exists() else 0
        try:
            after=fuzzer.add_seeds(self.harness,self.pending)
            if self.use_afl: afl.add_seeds(self.harness,self.pending)
        except BaseException as exc:
            self.last_flush_error=str(exc);logger.warning("corpus merge deferred: %s",exc); return 0
        for path in files:path.unlink(missing_ok=True)
        return max(0,after-before)
