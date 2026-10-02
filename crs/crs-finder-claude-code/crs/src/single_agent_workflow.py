#!/usr/bin/env python3
"""Single-agent discovery using the same candidate gate as alternate workflows."""
import logging
import sys
import time

from crs.src import prompts, runtime
from crs.src.claude_node import ClaudeResult, run_with_relaunch
from crs.src.completion import CompletionGate
from crs.src.limits import env_float, env_int

logger = logging.getLogger("run_crs")


def main() -> None:
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s [%(name)s] %(levelname)s %(message)s")
    runtime.install_sigterm_handler()
    ctx = runtime.boot()
    try:
        completion = CompletionGate.from_env(ctx.promoter)
        role = prompts.load_role("pov-gen", harness=ctx.harness, source_dir=ctx.source_dir)
        role = f"{role}\n\n{completion.instructions()}"
        task = prompts.build_user_prompt(target=ctx.target, harness=ctx.harness,
                                        pov_dir=ctx.pov_dir, diffs=ctx.diffs,
                                        seeds=ctx.seeds, bug_candidates=ctx.bug_candidates)
        (ctx.agent_work_dir / "agent_role.md").write_text(role)
        (ctx.agent_work_dir / "agent_prompt.txt").write_text(task)

        max_rounds = env_int("CRS_MAX_ROUNDS", 3, 1, 10)
        # Integer dollars; organizer budget is $50/Finder run, default leaves
        # This is the Finder's independent per-trial ceiling; Patcher has its own $50.
        cost_ceiling = env_float("CRS_COST_CEILING_USD", 50.0, 0.01, 50.0)

        def follow_up(result: ClaudeResult, round_num: int) -> str:
            return (
                f"Round {round_num + 1}. The prior completion decision was: "
                f"{completion.reason}. Continue with remaining reachable paths and "
                f"concrete hypotheses, avoiding signatures already present in the "
                f"ledger.\n\n{completion.instructions()}"
            )

        def log_path(round_num: int):
            if round_num == 1:
                return ctx.agent_work_dir / "claude_stream.jsonl"
            return ctx.agent_work_dir / f"claude_stream-round{round_num}.jsonl"

        results = run_with_relaunch(
            task,
            follow_up,
            cwd=ctx.source_dir,
            system_prompt=role,
            ledger=ctx.ledger,
            phase="single-agent",
            budget=ctx.budget,
            log_path=log_path,
            max_rounds=max_rounds,
            cost_ceiling_usd=cost_ceiling,
            completion_ready=completion,
        )
        if not results:
            logger.warning("Finder stopped before a model round could start: run budget exhausted")
            return
        result = results[-1]
        total_cost = sum(r.total_cost_usd or 0.0 for r in results)
        logger.info("Finder finished: rounds=%d is_error=%s returncode=%s total_cost=$%.2f",
                    len(results), result.is_error, result.returncode, total_cost)
        if result.is_error:
            raise SystemExit(1)
        logger.info("Early completion accepted=%s reason=%s", completion.accepted,
                    completion.reason)
        # Freeze candidate production, then allow the existing reviewer a
        # bounded drain. Signal interruption goes straight to cleanup.
        ctx.stop_generators()
        end = time.monotonic() + ctx.budget.remaining(completion.drain_seconds)
        while time.monotonic() < end:
            time.sleep(0.2)
        logger.info("Reviewed submissions: %d", ctx.promoter.submitted)
    finally:
        ctx.close()


if __name__ == "__main__":
    main()
