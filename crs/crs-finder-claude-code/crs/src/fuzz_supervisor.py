"""Python-owned, fail-open fuzzing lifecycle."""
from __future__ import annotations
import logging
import os
import re
import signal
import subprocess
import time
from pathlib import Path
from dataclasses import dataclass, field
from crs.src.limits import env_bool
from crs.tools import afl, fuzzer
from crs.tools.common import available_cpus, candidate_output, corpus_dir, require_harness, resolve_build_dir, seed_from_boot, set_affinity

logger=logging.getLogger("crs.fuzz_supervisor")

@dataclass
class FuzzSupervisor:
    harness: str
    # AFL++ is on by default (team decision 2026-09-29, spec R-22 amendment);
    # it stays fail-open, so a missing AFL build never stops libFuzzer.
    use_afl: bool = field(default_factory=lambda: env_bool("CRS_ENABLE_AFL", True))
    component_errors: dict[str,str] = field(default_factory=dict)
    started: bool = False
    diffs: tuple[Path, ...] = ()
    state_root: Path | None = None
    side_processes: dict[str, subprocess.Popen] = field(default_factory=dict)
    side_logs: dict[str, Path] = field(default_factory=dict)
    afl_active: bool = False
    side_paused: bool = False
    restart_blocked: bool = False
    restart_block_reason: str = ""
    plan: dict | None = None
    side_restarts: dict[str, int] = field(default_factory=dict)
    afl_restarts: int = 0
    afl_synced_at: float = 0.0
    afl_sync_seconds: float = 30.0
    max_restarts: int = 5

    def _focus_target(self) -> str | None:
        for diff in self.diffs[:4]:
            try:
                if diff.stat().st_size > 2_000_000:
                    continue
                for line in diff.read_text(errors="replace").splitlines():
                    if line.startswith("@@"):
                        match = re.search(r"([A-Za-z_][A-Za-z_0-9]*)\s*\(", line.split("@@")[-1])
                        if match:
                            return match.group(1)
            except OSError:
                continue
        return None

    def _delta_dictionary(self) -> Path | None:
        if self.state_root is None or not self.diffs:
            return None
        tokens = set()
        for diff in self.diffs[:4]:
            try:
                if diff.stat().st_size > 2_000_000:
                    continue
                for line in diff.read_text(errors="replace").splitlines():
                    if not line.startswith("+") or line.startswith("+++"):
                        continue
                    tokens.update(re.findall(r'"([A-Za-z_][A-Za-z_0-9.-]{2,31})"', line))
                    if len(tokens) >= 64:
                        break
            except OSError:
                continue
        if not tokens:
            return None
        path = self.state_root / "delta-fuzzer.dict"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join('"' + token + '"\n' for token in sorted(tokens)[:64]))
        return path

    def _start_side(self, name: str, cpus: list[int], extra: list[str], dictionary: Path | None = None) -> None:
        if not cpus or self.state_root is None:
            return
        current = self.side_processes.get(name)
        if current and current.poll() is None:
            return
        build = resolve_build_dir("asan", None)
        harness_binary = require_harness(build, self.harness)
        corpus = corpus_dir(self.harness)
        output = candidate_output(self.harness, None)
        corpus.mkdir(parents=True, exist_ok=True)
        output.mkdir(parents=True, exist_ok=True)
        seed_from_boot(corpus)
        command = fuzzer._build_cmd(harness_binary, corpus, output, seconds=0,
            jobs=len(cpus), max_len=None, dict_path=dictionary,
            extra=["-timeout=25", "-rss_limit_mb=2560", *extra])
        log_path = self.state_root / f"{name}-fuzzer.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("ab") as log:
            process = subprocess.Popen(command, stdout=log, stderr=log,
                stdin=subprocess.DEVNULL, start_new_session=True, close_fds=True,
                preexec_fn=lambda: set_affinity(cpus))
        self.side_processes[name] = process
        self.side_logs[name] = log_path

    def set_restart_policy(self, blocked: bool, reason: str = "") -> None:
        """Prevent watchdog restarts while deadline, disk, or replay pressure says no."""
        self.restart_blocked = bool(blocked)
        self.restart_block_reason = reason if blocked else ""

    def set_backpressure(self, paused: bool) -> None:
        """Mirror the primary fuzzer's replay-backlog pause on side instances."""
        if paused == self.side_paused:
            return
        for process in self.side_processes.values():
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGSTOP if paused else signal.SIGCONT)
                except ProcessLookupError:
                    continue
        self.side_paused = paused

    def _stop_sides(self) -> None:
        for process in self.side_processes.values():
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=5)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
        self.side_processes.clear()

    def start_all(self) -> None:
        """Plan disjoint CPU sets once, then start every configured engine (R-20/21/22)."""
        cpus = available_cpus()
        reserve = min(4, max(1, len(cpus) // 4))
        afl_count = min(4, max(2, len(cpus) // 8)) if self.use_afl and len(cpus) >= 8 else 0
        self.afl_active = bool(afl_count)
        os.environ["CRS_FUZZ_ENGINES"] = "libfuzzer,afl" if self.afl_active else "libfuzzer"
        side_budget = max(0, len(cpus) - reserve - afl_count - 1)
        value_profile = env_bool("CRS_LIBFUZZER_VALUE_PROFILE", env_bool("CRS_ENABLE_VALUE_PROFILE", False))
        value_count = 2 if value_profile and side_budget >= 2 else 0
        side_budget -= value_count
        focus = self._focus_target() if env_bool("CRS_ENABLE_DELTA_FOCUS", False) else None
        focus_count = 2 if focus and side_budget >= 2 else 0
        fuzz_count = max(1, len(cpus) - reserve - afl_count - value_count - focus_count)
        libfuzzer_cpus = cpus[:fuzz_count]
        value_cpus = cpus[fuzz_count:fuzz_count + value_count]
        focus_cpus = cpus[fuzz_count + value_count:fuzz_count + value_count + focus_count]
        afl_cpus = cpus[fuzz_count + value_count + focus_count:fuzz_count + value_count + focus_count + afl_count]
        os.environ["CRS_LIBFUZZER_CPUSET"] = ",".join(map(str, libfuzzer_cpus))
        if afl_cpus:
            os.environ["CRS_AFL_CPUSET"] = ",".join(map(str, afl_cpus))
        else:
            os.environ.pop("CRS_AFL_CPUSET", None)
        self.plan = {"libfuzzer": libfuzzer_cpus, "afl": afl_cpus, "sides": {
            "value-profile": (value_cpus, ["-use_value_profile=1"], None),
            "delta-focus": (focus_cpus, [f"-focus_function={focus}"] if focus else [],
                            self._delta_dictionary() if focus_count else None),
        }}
        self.start_libfuzzer()
        for name in self.plan["sides"]:
            self.start_side(name)
        if self.afl_active:
            self.start_afl()

    def start_libfuzzer(self) -> None:
        try:
            result=fuzzer.start(self.harness, seconds=0, jobs=len(self.plan["libfuzzer"]),
                extra=["-timeout=25", "-rss_limit_mb=2560"])
            if result not in {0,1}: raise RuntimeError(f"libFuzzer start returned {result}")
            self.started=True
        except BaseException as exc:
            self.component_errors["libfuzzer"]=str(exc); logger.exception("libFuzzer start failed")

    def start_side(self, name: str) -> None:
        allocated, flags, dictionary = self.plan["sides"][name]
        if not allocated:
            return
        try:
            self._start_side(name, allocated, flags, dictionary)
        except (OSError, ValueError, RuntimeError) as exc:
            self.component_errors[name] = str(exc)
            logger.warning("%s side fuzzer unavailable: %s", name, exc)

    def start_afl(self) -> None:
        try:
            afl.start(self.harness)
        except BaseException as exc:
            # Fail-open (R-22/R-51): record the error; libFuzzer keeps running.
            self.component_errors["afl"]=str(exc); logger.warning("AFL unavailable: %s",exc)

    def _afl_alive(self) -> bool:
        state = afl._read_state(self.harness)
        return any(afl._alive(pid) for pid in afl._state_pids(state))

    def _poll_afl(self) -> None:
        """Route AFL crashes to the replay gate and its queue into the shared corpus."""
        now = time.monotonic()
        if now - self.afl_synced_at >= self.afl_sync_seconds:
            self.afl_synced_at = now
            try:
                # Under replay backpressure leave crashes in AFL's own output dir;
                # they are collected, never lost, once the backlog drains.
                if not self.side_paused:
                    afl._collect_crashes(self.harness, None)
                afl._sync_queue_to_corpus(self.harness)
            except BaseException as exc:
                self.component_errors["afl-sync"] = str(exc)
        if self._afl_alive():
            return
        if self.restart_blocked:
            self.component_errors["afl-restart"] = self.restart_block_reason or "restart blocked"
        elif self.afl_restarts < self.max_restarts:
            self.afl_restarts += 1
            self.component_errors["afl"] = f"AFL exited; restart {self.afl_restarts}/{self.max_restarts}"
            self.start_afl()

    def poll(self) -> None:
        state=fuzzer._read_state(self.harness)
        alive=bool(state and fuzzer._alive(state.get("pid",-1)))
        if not alive:
            self.started=False
            if self.restart_blocked:
                self.component_errors["libfuzzer-restart"] = self.restart_block_reason or "restart blocked"
            else:
                self.component_errors.pop("libfuzzer-restart", None)
                # Restart only what died; a fresh supervisor plans first.
                self.start_all() if self.plan is None else self.start_libfuzzer()
        for name, process in list(self.side_processes.items()):
            if process.poll() is None:
                continue
            restarts = self.side_restarts.get(name, 0)
            self.component_errors[name] = f"side fuzzer exited with {process.returncode}"
            if self.restart_blocked or restarts >= self.max_restarts or self.plan is None:
                continue
            self.side_restarts[name] = restarts + 1
            self.start_side(name)
        if self.afl_active:
            self._poll_afl()

    @staticmethod
    def _log_progress(path: Path | None) -> dict:
        if path is None or not path.is_file():
            return {}
        try:
            with path.open("rb") as stream:
                stream.seek(max(0, path.stat().st_size - 65536))
                tail = stream.read().decode(errors="replace")
        except OSError:
            return {}
        matches = re.findall(r"#(\d+).*?\bcov:\s*(\d+)", tail)
        corpus = re.findall(r"\bcorp:\s*(\d+)", tail)
        crashes = sorted(set(re.findall(r"ERROR: AddressSanitizer:\s*([^\s]+)", tail)))
        result = {"last_reported_corpus_units": int(corpus[-1]) if corpus else 0,
            "observed_crash_classes": crashes[:16]}
        if matches:
            executions, coverage = matches[-1]
            result.update(last_executions=int(executions), last_reported_edges=int(coverage))
        return result

    def snapshot(self) -> dict:
        state=fuzzer._read_state(self.harness) or {}
        primary_log = state.get("log")
        return {"libfuzzer":{"alive":bool(state and fuzzer._alive(state.get("pid",-1))),
            "pid":state.get("pid"),"paused":state.get("paused",False),
            **self._log_progress(Path(primary_log) if primary_log else None)},
            "afl_enabled":self.afl_active,
            "afl_alive":self._afl_alive() if self.afl_active else False,
            "afl_restarts":self.afl_restarts,
            "side_restarts":dict(self.side_restarts),
            "side_instances":{name:{"alive":process.poll() is None,
                "pid":process.pid,"paused":self.side_paused,
                "log":str(self.side_logs.get(name,"")),
                **self._log_progress(self.side_logs.get(name))}
                for name,process in self.side_processes.items()},
            "restart_blocked":self.restart_blocked,
            "restart_block_reason":self.restart_block_reason,
            "errors":dict(self.component_errors)}

    def stop(self) -> None:
        self._stop_sides()
        try: fuzzer.stop(self.harness)
        except BaseException: logger.exception("libFuzzer stop failed")
        if self.afl_active:
            try: afl.stop(self.harness)
            except BaseException: logger.exception("AFL stop failed")
