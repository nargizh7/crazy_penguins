# crs-claude-code

A [CRS](https://github.com/oss-crs) (Cyber Reasoning System) that uses [Claude Code](https://docs.anthropic.com/en/docs/claude-code) to autonomously find and patch vulnerabilities in open-source projects.

Given boot-time vulnerability evidence, the agent generates an isolated candidate. The launcher independently checks its structure, rebuilds it twice, replays every supplied POV, runs functional tests, and promotes only the exact verified bytes for submission. A POV is required by default; static-only operation is explicit opt-in.

## How it works

```text
startup evidence → reproduce original PoVs → focused repair-context.json
        → Claude candidate directory
        → structural/path policy → build → replay every PoV → tests
        → repeat on fresh response state → immutable /patches promotion → submit
                                      failure ↘ bounded feedback retry (max 3)
```

1. **`run_patcher`** fetches available startup inputs (`POV`, `BUG_CANDIDATE`, `DIFF`, `SEED`) once, downloads source, and passes the fetched paths to the agent.
2. The launcher confirms every supplied POV reproduces against the original build, parses a bounded sanitizer summary, and prepares clean source plus nearby project-owned source context. Finder reports and prior diffs remain optional localization hints, not correctness evidence.
3. Claude starts from the versioned `repair-context.json`, confirms the underlying source condition, and writes one diff to a private `/work/patch-attempts/attempt-N/candidates` directory. It cannot write the official patch through the agent interface.
4. The gate checks patch type, size, paths, line/file limits, clean applicability, build output, patched POV results, tests, and digest stability. It repeats runtime verification before promotion.
5. Failed candidates produce structured feedback for a fresh attempt. After at most three attempts, only an accepted candidate is atomically copied into `/patches` and submitted once.

The agent is language-agnostic — it edits source and generates diffs while the builder sidecar handles compilation. The sanitizer type (`address` only in this CRS) is passed to the agent for context.

## Project structure

```
patcher.py             # Thin OSS-CRS entry point; gated mode is the default
patcher_core/          # Evidence, policy, verifier, retry, promotion, and time limits
pyproject.toml         # Package config (run_patcher entry point)
bin/
  compile_target       # Builder phase: compiles the target project
agents/
  claude_code.py       # Claude Code agent (default)
  claude_code.md       # CLAUDE.md template with libCRS tool docs
  sections/            # Dynamic CLAUDE.md section partial templates
  template.py          # Stub for creating new agents
oss-crs/
  crs.yaml             # CRS metadata (supported languages, models, etc.)
  example-compose.yaml # Example crs-compose configuration
  base.Dockerfile      # Base image: Ubuntu + Node.js + Claude Code CLI + Python
  builder.Dockerfile   # Build phase image
  patcher.Dockerfile   # Run phase image
  docker-bake.hcl      # Docker Bake config for the base image
  sample-litellm-config.yaml  # LiteLLM proxy config template
```

## Prerequisites

- **[oss-crs](https://github.com/oss-crs/oss-crs)** — the CRS framework (`crs-compose` CLI)

Builder and runner sidecars are injected automatically by the framework — no separate builder setup is needed.

## Quick start

### 1. Configure `crs-compose.yaml`

Copy `oss-crs/example-compose.yaml` and update the paths:

```yaml
crs-claude-code:
  source:
    local_path: /path/to/crs-claude-code
  cpuset: "2-7"
  memory: "16G"
  llm_budget: 10
  additional_env:
    CRS_AGENT: claude_code
    ANTHROPIC_MODEL: claude-opus-4-6

llm_config:
  # Optional: uncomment if you want OSS-CRS to inject an external LiteLLM endpoint.
  # litellm:
  #   mode: external
  #   external:
  #     url_env: EXTERNAL_LITELLM_API_BASE
  #     key_env: EXTERNAL_LITELLM_API_KEY
```

### 2. Optional LiteLLM setup

If you want OSS-CRS to inject an external LiteLLM endpoint, uncomment the `llm_config` block and make sure `EXTERNAL_LITELLM_API_BASE` and `EXTERNAL_LITELLM_API_KEY` are set. `oss-crs/sample-litellm-config.yaml` remains available as a reference template for LiteLLM-backed setups.

### 3. Run with oss-crs

```bash
crs-compose up -f crs-compose.yaml
```

## Configuration

| Environment variable | Default | Description |
|---|---|---|
| `CRS_AGENT` | `claude_code` | Agent module name (maps to `agents/<name>.py`) |
| `ANTHROPIC_MODEL` | unset | Primary Claude model read from the environment |
| `CLAUDE_CODE_SUBAGENT_MODEL` | unset | Optional model for Claude Code subagents |
| `ANTHROPIC_DEFAULT_OPUS_MODEL` | unset | Optional env override for the `opus` alias |
| `ANTHROPIC_DEFAULT_SONNET_MODEL` | unset | Optional env override for the `sonnet` alias |
| `ANTHROPIC_DEFAULT_HAIKU_MODEL` | unset | Optional env override for the `haiku` alias |
| `AGENT_TIMEOUT` | `0` (no limit) | Legacy-mode timeout; gated mode uses `PATCHER_AGENT_ATTEMPT_SECONDS` |
| `PATCHER_MODE` | `gated` | `gated` for deterministic promotion; `legacy` only for baseline comparison |
| `PATCHER_RUN_BUDGET_SECONDS` | `6600` | Shared generation and verification deadline |
| `PATCHER_AGENT_ATTEMPT_SECONDS` | `600` | Maximum time for each gated model attempt |
| `PATCHER_CHEAP_ATTEMPT_SECONDS` | `600` | Maximum time for attempt 1 when a later escalation model is configured |
| `PATCHER_MODELS` | empty | Ordered models: first is the cheap attempt; later attempts stay on the last escalation model |
| `PATCHER_VERIFICATION_RESERVE_SECONDS` | `600` | Minimum budget retained before starting another model attempt |
| `PATCHER_VERIFICATION_RESERVE_MULTIPLIER_PERCENT` | `125` | Dynamic reserve multiplier applied to two observed verification passes |
| `PATCHER_CONTEXT_SOURCE_TIMEOUT_SECONDS` | `120` | Maximum time to prepare clean source for the repair packet |
| `PATCHER_CONTEXT_LOG_CHARS` | `12000` | Maximum reproduced log characters parsed per PoV |
| `PATCHER_CONTEXT_SOURCE_LINES` | `20` | Source lines retained before and after the best project frame |
| `PATCHER_CONTEXT_MAX_SOURCE_CHARS` | `16000` | Maximum source-excerpt characters retained per PoV |
| `PATCHER_MAX_ATTEMPTS` | `3` | Maximum sequential candidate attempts |
| `PATCHER_CANDIDATE_WAIT_SECONDS` | `2` | Time to wait for an agent-written diff to stabilize |
| `PATCHER_BUILD_TIMEOUT_SECONDS` | `1800` | Per-build verification timeout |
| `PATCHER_POV_TIMEOUT_SECONDS` | `300` | Per-POV reproduction/replay timeout |
| `PATCHER_TEST_TIMEOUT_SECONDS` | `1800` | Functional-test timeout |
| `PATCHER_MAX_PATCH_BYTES` | `4194304` | Candidate byte limit |
| `PATCHER_MAX_CHANGED_FILES` | `128` | Changed-path limit |
| `PATCHER_MAX_CHANGED_LINES` | `20000` | Added-plus-deleted line limit |
| `PATCHER_ALLOWED_PATHS` | empty | Optional comma-separated allow patterns; empty permits normal target paths |
| `PATCHER_DENIED_PATHS` | `.git/**,.aixcc/**` | Comma-separated protected path patterns |
| `PATCHER_ALLOW_NO_POV` | `false` | Explicitly permit static-only build/test gating |

These are standard Claude Code env vars. The CRS reads whatever values you provide in `additional_env`; if you want reproducible benchmarking, set each one explicitly.

The submitted profile uses `deepseek/deepseek-v4.1-flash` for attempt 1 and
`zai-org/GLM-5.3` for attempts 2–3. Both are aliases served by the evaluator's
internal LiteLLM proxy; the agent container never receives either upstream key.

## Runtime behavior

- **Execution**: `claude -p --dangerously-skip-permissions --append-system-prompt <rules>` (non-interactive, full permissions)
- **Instruction file**: `CLAUDE.md` generated per run in the target repo
- **LiteLLM proxy**: Framework provides `OSS_CRS_LLM_API_URL` + `OSS_CRS_LLM_API_KEY`; agent remaps to `ANTHROPIC_BASE_URL` + `ANTHROPIC_AUTH_TOKEN`

Debug artifacts:
- Log directory: `/root/.claude` (registered via `register-log-dir`)
- Per-attempt logs: `/work/patch-attempts/attempt-N/agent/`
- Per-attempt repair packet: `/work/patch-attempts/attempt-N/repair-context.json`
- Current gate state: `/work/patch-evidence/PATCH_STATE.json`
- Append-only gate history: `/work/patch-evidence/events.jsonl`
- Claude Code internal logs: `/root/.claude/debug/`

## Patch submission

The agent is instructed to satisfy these criteria before writing a candidate, and the launcher independently enforces them:

1. **Builds** — compiles successfully
2. **POVs don't crash** — all provided POV variants pass (if POVs were provided)
3. **Tests pass** — project test suite passes (or skipped if none exists)
4. **Semantically correct** — fixes the root cause with a minimal patch

Gated mode is fail-closed: missing return codes, missing rebuild IDs, timeouts, mutations, malformed patches, disallowed paths, remaining sanitizer failures, or failed tests prevent promotion. `PATCHER_MODE=legacy` retains the old trust-based first-diff behavior only for controlled comparisons.

## Adding a new agent

1. Copy `agents/template.py` to `agents/my_agent.py`.
2. Implement `setup()` and `run()`.
3. Set `CRS_AGENT=my_agent`.

The agent receives:
- **setup(source_dir, config)** config keys:
  - `llm_api_url` — optional LiteLLM base URL
  - `llm_api_key` — optional LiteLLM key
  - `claude_home` — path for Claude Code state/logs
- **source_dir** — clean git repo of the target project
- **pov_dir** — boot-time POV input directory (may be empty)
- **bug_candidate_dir** — boot-time bug-candidate directory (may be empty)
- **diff_dir** — boot-time diff directory (may be empty)
- **seed_dir** — boot-time seed directory (may be empty)
- **harness** — harness name for `run-pov`
- **patches_dir** — write exactly one candidate `.diff` here; gated mode passes a private attempt directory
- **work_dir** — scratch space
- **language** — target language (c, c++, jvm)
- **sanitizer** — sanitizer type (`address` only)
- **timeout_seconds** — optional per-attempt deadline supplied by gated mode
- **retry_feedback_path** — optional JSON result from the preceding rejected attempt
- **repair_context_path** — optional launcher-generated JSON containing bounded reproduction and source context
- **clean_source_dir** — optional prepared clean target-source tree used for edits and diff generation
All optional inputs are boot-time only. The patcher fetches them once and passes directory paths to the agent; no new POVs, bug-candidates, diff files, or seeds appear during the run.

The agent has access to three libCRS commands (builder/runner sidecars are resolved automatically via `BUILDER_MODULE` env var set by the framework):
- `libCRS apply-patch-build <patch.diff> <response_dir>` — build a patch
- `libCRS run-pov <pov> <response_dir> --harness <h> [--rebuild-id <id>]` — test against a POV (omit `--rebuild-id` for base build)
- `libCRS apply-patch-test <patch.diff> <response_dir>` — run the project's test suite

For transparent diagnostics, always inspect response_dir logs:
- Build: `stdout.log`, `stderr.log`, `retcode`
- POV: `stdout.log`, `stderr.log`, `retcode`
- Test: `stdout.log`, `stderr.log`, `retcode`
