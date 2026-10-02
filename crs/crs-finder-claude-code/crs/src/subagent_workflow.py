#!/usr/bin/env python3
"""Optional bounded Claude orchestration using the shared candidate promoter."""
import logging
import sys
import time

from crs.src import runtime, prompts
from crs.src.claude_node import ClaudeResult, run_with_relaunch
from crs.src.completion import CompletionGate
from crs.src.limits import env_float, env_int

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("run_crs_subagents")

def main() -> None:
    runtime.install_sigterm_handler()
    ctx = runtime.boot()
    try:
        completion = CompletionGate.from_env(ctx.promoter)
        # Install the Claude Code subagent definitions into .claude/agents/ so the
        # orchestrator can delegate to them by name via the Task tool.
        installed = prompts.install_agents(ctx.source_dir, ctx.harness)
        logger.info("Installed %d subagent(s): %s", len(installed), ", ".join(installed))

        # The orchestrator's role/system prompt (crs/roles/orchestrator.md).
        orchestrator_role = prompts.load_role(
            "orchestrator", harness=ctx.harness, source_dir=ctx.source_dir)
        orchestrator_role = f"{orchestrator_role}\n\n{completion.instructions()}"

        task = (
            f"Coordinate the seed-gen, pov-gen, and pov-gen-cov subagents to find "
            f"vulnerabilities in `{ctx.target}` through harness `{ctx.harness}`, staging "
            f"candidate inputs for Python replay to `{ctx.pov_dir}`. Read CLAUDE.md. Launch all "
            f"three subagents in parallel now within the run budget."
        )

        max_rounds = env_int("CRS_MAX_ROUNDS", 3, 1, 10)
        # Integer dollars; organizer budget is $50/Finder run. Multi-harness
        # benchmarks under this entrypoint have measured as high as ~$50 for
        # a *single* round, so this ceiling matters more here than for
        # run_crs - see the real per-harness cost data in the main README.
        cost_ceiling = env_float("CRS_COST_CEILING_USD", 50.0, 0.01, 50.0)

        def follow_up(result: ClaudeResult, round_num: int) -> str:
            return (
                f"Round {round_num + 1}. The prior completion decision was: "
                f"{completion.reason}. Relaunch workers against remaining concrete "
                f"gaps and avoid signatures already present in the ledger.\n\n"
                f"{completion.instructions()}"
            )

        def log_path(round_num: int):
            if round_num == 1:
                return ctx.agent_work_dir / "orchestrator_stream.jsonl"
            return ctx.agent_work_dir / f"orchestrator_stream-round{round_num}.jsonl"

        logger.info("Invoking subagent orchestrator for harness %s", ctx.harness)
        # Python promotes proofs; the seed exchange watches the shared corpus.
        results = run_with_relaunch(
            task,
            follow_up,
            cwd=ctx.source_dir,
            system_prompt=orchestrator_role,
            ledger=ctx.ledger,
            phase="subagent-orchestrator",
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
        if result.is_error:
            raise SystemExit(1)
        logger.info("orchestrator finished: rounds=%d is_error=%s turns=%s total_cost=$%.2f",
                    len(results), result.is_error, result.num_turns, total_cost)
        logger.info("Early completion accepted=%s reason=%s", completion.accepted,
                    completion.reason)
        ctx.stop_generators()
        end = time.monotonic() + ctx.budget.remaining(completion.drain_seconds)
        while time.monotonic() < end:
            time.sleep(0.2)
        logger.info("Reviewed submissions: %d", ctx.promoter.submitted)

    finally:
        ctx.close()


if __name__ == "__main__":
    main()
