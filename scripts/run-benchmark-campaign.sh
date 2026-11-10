#!/usr/bin/env bash
# Run a full Finder -> push -> Patcher -> push -> report campaign for one benchmark.
# Every stage is logged and independently verified; a stage that fails is reported
# as failed with its real cause, never reported as success.
set -uo pipefail

# Bash reads scripts incrementally. Run from a private snapshot so updating this
# repository during a long CRSBench job cannot splice two script revisions
# together and produce a late syntax error.
if [ -z "${CRSBENCH_CAMPAIGN_SNAPSHOT:-}" ]; then
  CRSBENCH_CAMPAIGN_SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
  CRSBENCH_CAMPAIGN_SNAPSHOT="$(mktemp "${TMPDIR:-/tmp}/run-benchmark-campaign.XXXXXX")"
  cp "${BASH_SOURCE[0]}" "$CRSBENCH_CAMPAIGN_SNAPSHOT"
  export CRSBENCH_CAMPAIGN_SOURCE_DIR CRSBENCH_CAMPAIGN_SNAPSHOT
  exec bash "$CRSBENCH_CAMPAIGN_SNAPSHOT" "$@"
fi
trap 'rm -f -- "$CRSBENCH_CAMPAIGN_SNAPSHOT"' EXIT

SCRIPT_DIR="$CRSBENCH_CAMPAIGN_SOURCE_DIR"
SOLUTION_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
if [ -f "$SOLUTION_DIR/CRC-Evaluate/pyproject.toml" ]; then
  EVALUATOR_DIR="$SOLUTION_DIR/CRC-Evaluate"
elif [ -f "$SOLUTION_DIR/workspace/tools/CRC-Evaluate/pyproject.toml" ]; then
  EVALUATOR_DIR="$SOLUTION_DIR/workspace/tools/CRC-Evaluate"
else
  echo "ERROR: CRC-Evaluate was not found at either supported local path:" >&2
  echo "  $SOLUTION_DIR/CRC-Evaluate" >&2
  echo "  $SOLUTION_DIR/workspace/tools/CRC-Evaluate" >&2
  exit 1
fi

BENCHMARK=""
HARNESS=""
MODE=""
SHORT=""
PUSH=1
SKIP_PATCHER=0
ALLOW_HIGH_HARNESS=0
AUTO_SYNC=1
RESOURCE_PROFILE="local"
AUTH_MODE="litellm"

usage() {
  cat <<'EOF'
Usage: scripts/run-benchmark-campaign.sh --benchmark NAME [options]

  --benchmark NAME   Benchmark to run, e.g. afc-mongoose-full-01   (required)
  --harness NAME     Harness name (default: first in .aixcc/meta.yaml)
  --mode MODE        full | delta (default: inferred from benchmark name)
  --short NAME       Config short name, e.g. mongoose for finder-mongoose.yaml
                     (default: auto-detected, falls back to the full name)
  --skip-patcher     Run the Finder stages only
  --no-push          Do everything except git commit/push
  --no-sync          Do not auto-pull origin/main before starting CRSBench
  --resource-profile PROFILE
                     local (default): fit the generated run config to Docker's
                     available CPUs and 80% of its memory; official: use 16 CPUs / 64G
  --auth-mode MODE   litellm (default and only mode): DeepSeek plus organizer
                     GLM credentials from the root .env. Models and CRS env come
                     from configs/{finder,patcher}-claude-code.yaml.
  --allow-high-harness-count
                     Required to proceed past the high-harness-count guard
                     (see below); without it the script aborts instead of
                     risking the disk-exhaustion pattern that crashed Docker
                     on afc-wireshark-full-01 (7 harnesses, 318GB)
  -h, --help         Show this help

Logs stream to logs/campaign-<benchmark>-<timestamp>/ and are safe to tail
live from another terminal.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --benchmark) BENCHMARK="$2"; shift 2 ;;
    --harness) HARNESS="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --short) SHORT="$2"; shift 2 ;;
    --resource-profile) RESOURCE_PROFILE="$2"; shift 2 ;;
    --auth-mode) AUTH_MODE="$2"; shift 2 ;;
    --skip-patcher) SKIP_PATCHER=1; shift ;;
    --no-push) PUSH=0; shift ;;
    --no-sync) AUTO_SYNC=0; shift ;;
    --allow-high-harness-count) ALLOW_HIGH_HARNESS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$BENCHMARK" ] || { echo "ERROR: --benchmark is required" >&2; usage >&2; exit 2; }
case "$RESOURCE_PROFILE" in
  local|official) ;;
  *) echo "ERROR: --resource-profile must be local or official" >&2; usage >&2; exit 2 ;;
esac

case "$AUTH_MODE" in
  litellm) ;;
  oauth) echo "ERROR: OAuth mode was removed (GLM-only via the organizer key); use --auth-mode litellm" >&2; exit 2 ;;
  *) echo "ERROR: --auth-mode must be litellm" >&2; usage >&2; exit 2 ;;
esac

preflight_sync_latest() {
  [ "$AUTO_SYNC" -eq 1 ] || return 0
  [ -z "${CRSBENCH_CAMPAIGN_SYNCED:-}" ] || return 0

  local before after branch local_status ahead_behind
  cd "$SOLUTION_DIR" || exit 1
  before="$(git rev-parse HEAD 2>/dev/null)" || {
    echo "FATAL: cannot resolve current git HEAD for preflight sync" >&2
    exit 1
  }
  branch="$(git branch --show-current 2>/dev/null)"
  branch="${branch:-detached}"
  local_status="$(git status --short 2>/dev/null)"

  printf '[%s] Preflight status before sync: branch=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$branch"
  if [ -n "$local_status" ]; then
    printf '%s\n' "$local_status"
  else
    printf 'clean\n'
  fi

  printf '[%s] Preflight sync: switch to main, fetch origin/main, compare, fast-forward, update submodules\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  git switch main || {
    echo "FATAL: preflight sync could not switch to main; commit/stash conflicting local changes first, or pass --no-sync" >&2
    exit 1
  }
  git fetch origin main || {
    echo "FATAL: preflight sync could not fetch origin/main; fix network/auth, or pass --no-sync for an intentional local-only run" >&2
    exit 1
  }
  ahead_behind="$(git rev-list --left-right --count HEAD...origin/main 2>/dev/null)" || {
    echo "FATAL: preflight sync could not compare HEAD with origin/main" >&2
    exit 1
  }
  printf '[%s] Preflight remote check: HEAD...origin/main = %s (left=local ahead, right=remote ahead)\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$ahead_behind"
  case "$ahead_behind" in
    "0	0"|"0 0")
      printf '[%s] Preflight remote check: already on latest origin/main\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      ;;
  esac
  git merge --ff-only origin/main || {
    echo "FATAL: preflight sync could not fast-forward to origin/main; resolve divergence/local conflicts before running" >&2
    exit 1
  }
  git submodule update --init --recursive || {
    echo "FATAL: preflight sync could not update submodules" >&2
    exit 1
  }

  after="$(git rev-parse HEAD 2>/dev/null)" || exit 1
  export CRSBENCH_CAMPAIGN_SYNCED=1
  if [ "$after" != "$before" ]; then
    printf '[%s] Preflight sync updated repository %s -> %s; re-execing latest campaign script\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$before" "$after"
    rm -f -- "${CRSBENCH_CAMPAIGN_SNAPSHOT:-}"
    unset CRSBENCH_CAMPAIGN_SNAPSHOT CRSBENCH_CAMPAIGN_SOURCE_DIR
    exec bash "$SOLUTION_DIR/scripts/run-benchmark-campaign.sh" "$@"
  fi
}

preflight_sync_latest "$@"

STAMP="$(date +%Y%m%d-%H%M%S)"
LOG_DIR="$SOLUTION_DIR/logs/campaign-$BENCHMARK-$STAMP"
mkdir -p "$LOG_DIR"
MASTER_LOG="$LOG_DIR/campaign.log"
SUMMARY="$LOG_DIR/campaign-summary.md"

log() { printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$MASTER_LOG"; }
fail_reason() { printf '%s' "$1" > "$LOG_DIR/$2.status"; }

log "Campaign start: benchmark=$BENCHMARK"
log "Logs: $LOG_DIR"

# ---------------------------------------------------------------- resolution
RESULTS="$EVALUATOR_DIR/.run/sanity/team-01/results/experiment-data"

case "$BENCHMARK" in
  *-full-*) MODE="${MODE:-full}" ;;
  *)        MODE="${MODE:-delta}" ;;
esac

# A config may be named for the short form (finder-mongoose.yaml, hand-written)
# or the full benchmark (finder-afc-mongoose-full-01.yaml, from gen-configs).
if [ -z "$SHORT" ]; then
  for candidate in $(printf '%s\n' "$BENCHMARK" | sed -E 's/^(afc|atlanta|asc)-//; s/-(full|delta)-[0-9]+$//') "$BENCHMARK"; do
    if [ -f "$EVALUATOR_DIR/.run/sanity/team-01/finder-$candidate.yaml" ]; then
      SHORT="$candidate"; break
    fi
  done
  SHORT="${SHORT:-$BENCHMARK}"
fi

FINDER_CFG=".run/sanity/team-01/finder-$SHORT.yaml"
PATCHER_CFG=".run/sanity/team-01/patcher-$SHORT.yaml"
FINDER_EXP="team-01-finder-$SHORT"
PATCHER_EXP="team-01-patcher-$SHORT"

if [ -z "$HARNESS" ] && [ -f "$EVALUATOR_DIR/benchmarks/$BENCHMARK/.aixcc/meta.yaml" ]; then
  HARNESS="$(cd "$EVALUATOR_DIR" && uv run python -c \
    'import sys,yaml; m=yaml.safe_load(open(sys.argv[1])); print(m["harness_files"][0]["name"])' \
    "benchmarks/$BENCHMARK/.aixcc/meta.yaml" 2>/dev/null)"
fi

log "Resolved: short=$SHORT mode=$MODE harness=${HARNESS:-<unresolved>}"
log "Finder config: $FINDER_CFG"

# --------------------------------------------------- harness-count guard
# 7-harness afc-wireshark-full-01 crashed Docker via 318GB of disk exhaustion
# from per-harness rebuilds. This crsbench version rebuilds fully per harness,
# so harness count - not benchmark size - is what predicts that risk.
if [ -f "$EVALUATOR_DIR/benchmarks/$BENCHMARK/.aixcc/meta.yaml" ]; then
  HCOUNT="$(cd "$EVALUATOR_DIR" && uv run python -c \
    'import sys,yaml; print(len(yaml.safe_load(open(sys.argv[1]))["harness_files"]))' \
    "benchmarks/$BENCHMARK/.aixcc/meta.yaml" 2>/dev/null)"
  if [ -n "${HCOUNT:-}" ] && [ "$HCOUNT" -ge 5 ] && [ "$ALLOW_HIGH_HARNESS" -ne 1 ]; then
    log "FATAL: $BENCHMARK has $HCOUNT harnesses. 7-harness afc-wireshark-full-01"
    log "       already crashed Docker this way (318GB disk exhaustion from"
    log "       per-harness rebuilds). afc-systemd-full-01 (5 harnesses) was"
    log "       deliberately never started for the same reason."
    log "       Pass --allow-high-harness-count to proceed anyway."
    exit 1
  fi
fi

# ------------------------------------------------ generate a missing config
# Mirrors README block 1's "brand-new benchmark" step exactly, so block 6
# genuinely chains blocks 1-5 instead of only covering the common case.
if [ ! -f "$EVALUATOR_DIR/$FINDER_CFG" ] || { [ "$SKIP_PATCHER" -ne 1 ] && [ ! -f "$EVALUATOR_DIR/$PATCHER_CFG" ]; }; then
  # Generate when EITHER the finder config or (for a full round) the patcher
  # config is missing. A stale short-name finder config used to satisfy the
  # finder check alone, so gen-configs never ran and the Patcher skipped for a
  # missing patcher-<short>.yaml. gen-configs writes the full-benchmark-name
  # pair, and the SHORT switch below points both stages at that matched pair.
  log "Missing finder and/or patcher config for $BENCHMARK - generating both via gen-configs"
  cd "$EVALUATOR_DIR" || exit 1
  ls "benchmarks/$BENCHMARK" >/dev/null 2>&1 || \
    uv run crsbench download --dataset crsbench --benchmarks "$BENCHMARK" \
      >>"$LOG_DIR/generate-config.log" 2>&1
  HARNESSES_CSV="$(uv run python -c \
    'import sys,yaml; m=yaml.safe_load(open(sys.argv[1])); print(",".join(h["name"] for h in m["harness_files"]))' \
    "benchmarks/$BENCHMARK/.aixcc/meta.yaml" 2>>"$LOG_DIR/generate-config.log")"
  # Fourth queue column = trial sanitizer(s). gen-configs.sh honors it; without
  # it every trial is `address`. The qualification set runs pcre2 under
  # `undefined` only, so an address-only trial measures a run the organizer
  # never scores (v3 pcre2 found cpv_0/cpv_1 and could not have found cpv_2).
  SANITIZERS_CSV="$(uv run python "$SOLUTION_DIR/scripts/benchmark-sanitizers.py" "$BENCHMARK" \
    --qualification-set "${QUALIFICATION_SET:-$EVALUATOR_DIR/.run/team-crazy-penguins/qualification_set.tsv}" \
    --meta "benchmarks/$BENCHMARK/.aixcc/meta.yaml" --explain 2>>"$LOG_DIR/generate-config.log" || echo address)"
  log "Trial sanitizers for $BENCHMARK: $SANITIZERS_CSV"
  grep -Eq "^${BENCHMARK}[[:space:]]" .run/sanity/queue.tsv || \
    printf '%s\t%s\t%s\t%s\n' "$BENCHMARK" "$MODE" "$HARNESSES_CSV" "$SANITIZERS_CSV" >> .run/sanity/queue.tsv
  ./scripts/run-queue/gen-configs.sh "$BENCHMARK" >>"$LOG_DIR/generate-config.log" 2>&1
  perl -0pi -e 's/CLAUDE_CODE_OAUTH_TOKEN: ""/CLAUDE_CODE_OAUTH_TOKEN: "\${CLAUDE_CODE_OAUTH_TOKEN}"/g' \
    ".run/sanity/team-01/finder-$BENCHMARK.yaml" ".run/sanity/team-01/patcher-$BENCHMARK.yaml" \
    2>>"$LOG_DIR/generate-config.log"
  # Models, CRS env and the official time limits are applied to the private
  # runtime copy below (apply_run_profile), from configs/*-claude-code*.yaml.
  # gen-configs.sh names the config after the full benchmark, not $SHORT.
  SHORT="$BENCHMARK"
  FINDER_CFG=".run/sanity/team-01/finder-$SHORT.yaml"
  PATCHER_CFG=".run/sanity/team-01/patcher-$SHORT.yaml"
  FINDER_EXP="team-01-finder-$SHORT"
  PATCHER_EXP="team-01-patcher-$SHORT"
fi

[ -f "$EVALUATOR_DIR/$FINDER_CFG" ] || {
  log "FATAL: $FINDER_CFG still does not exist after generation attempt."
  log "       See generate-config.log - likely the benchmark name is wrong"
  log "       or it is not in the CRSBench dataset."
  exit 1
}

# A full round needs the patcher config too. Fail loudly here instead of
# silently skipping the Patcher stage later for a missing config.
[ "$SKIP_PATCHER" -eq 1 ] || [ -f "$EVALUATOR_DIR/$PATCHER_CFG" ] || {
  log "FATAL: $PATCHER_CFG still does not exist after generation attempt."
  log "       A full Finder->Patcher round needs it; see generate-config.log."
  log "       (Pass --skip-patcher for a Finder-only run.)"
  exit 1
}

# Keep the generated sanity configs intact. Each campaign gets private runtime
# copies so local resource fitting cannot change the official source profile.
FINDER_RUN_CFG="$LOG_DIR/finder-runtime.yaml"
PATCHER_RUN_CFG="$LOG_DIR/patcher-runtime.yaml"
cp "$EVALUATOR_DIR/$FINDER_CFG" "$FINDER_RUN_CFG" || exit 1
[ ! -f "$EVALUATOR_DIR/$PATCHER_CFG" ] || cp "$EVALUATOR_DIR/$PATCHER_CFG" "$PATCHER_RUN_CFG" || exit 1

if [ "$RESOURCE_PROFILE" = official ]; then
  RUN_CPUS=16
  RUN_MEMORY_GIB=64
  log "Resource profile: official (16 CPUs, 64G memory limit per trial)"
else
  DOCKER_RESOURCES="$(docker info --format '{{.NCPU}} {{.MemTotal}}' 2>/dev/null)" || {
    log "FATAL: cannot read Docker CPU and memory allocation; start Docker and retry"
    exit 1
  }
  read -r DOCKER_CPUS DOCKER_MEMORY_BYTES <<< "$DOCKER_RESOURCES"
  if ! [[ "${DOCKER_CPUS:-}" =~ ^[0-9]+$ && "${DOCKER_MEMORY_BYTES:-}" =~ ^[0-9]+$ ]] || \
      [ "$DOCKER_CPUS" -lt 1 ] || [ "$DOCKER_MEMORY_BYTES" -lt 4294967296 ]; then
    log "FATAL: Docker reports unusable local resources: ${DOCKER_RESOURCES:-empty}"
    exit 1
  fi
  RUN_CPUS="$DOCKER_CPUS"
  [ "$RUN_CPUS" -le 16 ] || RUN_CPUS=16
  RUN_MEMORY_GIB=$((DOCKER_MEMORY_BYTES * 80 / 100 / 1073741824))
  [ "$RUN_MEMORY_GIB" -le 64 ] || RUN_MEMORY_GIB=64
  [ "$RUN_MEMORY_GIB" -ge 4 ] || {
    log "FATAL: Docker memory allocation is too small for local-fit mode"
    exit 1
  }
  DOCKER_MEMORY_GIB="$(awk -v bytes="$DOCKER_MEMORY_BYTES" 'BEGIN { printf "%.1f", bytes / 1073741824 }')"
  log "Resource profile: local (Docker reports ${DOCKER_CPUS} CPUs / ${DOCKER_MEMORY_GIB}GiB; using ${RUN_CPUS} CPUs / ${RUN_MEMORY_GIB}G per trial)"
fi

adjust_runtime_config() {
  local config="$1"
  [ -f "$config" ] || return 0
  uv run --project "$EVALUATOR_DIR" python - "$config" "$RUN_CPUS" "$RUN_MEMORY_GIB" <<'PY'
import sys
from pathlib import Path
import yaml

path = Path(sys.argv[1])
cpus = int(sys.argv[2])
memory = f"{int(sys.argv[3])}G"
data = yaml.safe_load(path.read_text())
data.setdefault("worker", {})["cores_per_job"] = cpus
resources = data.setdefault("resources", {})
resources["cores_per_trial"] = cpus
resources["memory_per_trial"] = memory
for entry in data.get("crs_compose", {}).values():
    if isinstance(entry, dict):
        if "num_cores" in entry:
            entry["num_cores"] = cpus
        if "mem_limit" in entry:
            entry["mem_limit"] = memory
path.write_text(yaml.safe_dump(data, sort_keys=False))
PY
}

adjust_runtime_config "$FINDER_RUN_CFG" || {
  log "FATAL: could not apply $RESOURCE_PROFILE resource limits to Finder config"
  exit 1
}
adjust_runtime_config "$PATCHER_RUN_CFG" || {
  log "FATAL: could not apply $RESOURCE_PROFILE resource limits to Patcher config"
  exit 1
}

# Apply the auth profile, model/env settings and official CRC time limits to the
# private runtime copies. Settings come from the same configs/*.yaml profiles the
# single-stage wrappers use, and time limits from CRC-Evaluate's organizer
# templates, so no campaign value can drift from the official profile.
apply_run_profile() {
  local config="$1" stage="$2"
  [ -f "$config" ] || return 0
  uv run --project "$EVALUATOR_DIR" python - "$config" "$stage" "$AUTH_MODE" \
      "$SOLUTION_DIR" "$EVALUATOR_DIR" <<'PY'
import os
import re
import sys
from pathlib import Path
import yaml

path, stage, mode, solution, evaluator = sys.argv[1:6]
data = yaml.safe_load(Path(path).read_text())
template = (Path(evaluator) / "scripts/run-queue/templates" / f"{stage}.yaml.tmpl").read_text()
block = re.search(r"^runtime:\n(?:[ \t].*\n|\n)+", template, re.M).group(0)
block = block.replace("{{COST_BUDGET}}", "50")
official = yaml.safe_load(re.sub(r"\{\{[A-Z_]+\}\}", "null", block))["runtime"]
runtime = data.setdefault("runtime", {})
for key in ("max_total_time", "build_timeout", "run_timeout", "verify_timeout",
            "per_pov_verify_timeout", "pov_early_stop"):
    if key in official:
        runtime[key] = official[key]
compose = data.setdefault("crs_compose", {})
if mode == "litellm":
    runtime["litellm"] = dict(official["litellm"])
    compose["litellm_config_path"] = str(Path(solution) / "configs" / "litellm-config.yaml")
suffix = "-oauth" if mode == "oauth" else ""
profile = yaml.safe_load((Path(solution) / "configs" / f"{stage}-claude-code{suffix}.yaml").read_text())
env = profile[f"crs-{stage}-claude-code"].get("additional_env", {})
for entry in compose.values():
    if isinstance(entry, dict) and isinstance(entry.get("additional_env"), dict):
        additional = entry["additional_env"]
        additional.pop("CRS_RUN_BUDGET", None)  # crs.yaml carries the official budget
        if mode == "litellm":
            additional.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
        additional.update({key: str(value) for key, value in env.items()})
        # Opt-in launch-time overrides from the host env (unset -> unchanged, so
        # the default INFO logging is preserved). Set e.g. CRS_LOG_LEVEL=DEBUG
        # before the campaign command to raise the Finder controller's verbosity.
        for _k in ("CRS_LOG_LEVEL",):
            _v = os.environ.get(_k)
            if _v:
                additional[_k] = _v
Path(path).write_text(yaml.safe_dump(data, sort_keys=False))
PY
}

apply_run_profile "$FINDER_RUN_CFG" finder || {
  log "FATAL: could not apply the $AUTH_MODE run profile to the Finder config"
  exit 1
}
apply_run_profile "$PATCHER_RUN_CFG" patcher || {
  log "FATAL: could not apply the $AUTH_MODE run profile to the Patcher config"
  exit 1
}
log "Run profile: auth=$AUTH_MODE, models and env from configs/, official CRC time limits"

# ----------------------------------------------------------------- preflight
# An unset OAuth token yields a container that exits in seconds with zero output.
# This is the exact failure that produced a 0-patch Patcher run on 2026-09-22,
# so it is a hard abort rather than a warning.
# shellcheck disable=SC1090
source "$SOLUTION_DIR/scripts/load-local-env.sh"
if [ "$AUTH_MODE" = oauth ]; then
  load_claude_oauth_env "$SOLUTION_DIR"
else
  load_litellm_upstream_env "$SOLUTION_DIR"
fi

if [ "$AUTH_MODE" = oauth ]; then
  if [ -z "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]; then
    log "FATAL: CLAUDE_CODE_OAUTH_TOKEN is empty after sourcing .env."
    log "       Containers would start and exit instantly with no output."
    exit 1
  fi
  log "Preflight OK: OAuth token present (${#CLAUDE_CODE_OAUTH_TOKEN} chars)"
else
  # A missing key or a model the proxy does not serve fails every LLM call; check
  # both before spending hours on builds. The key itself is never printed.
  # --cache verifies prompt caching is live on every primary Claude route and
  # rejects a Claude route left on the cache-losing openai/ path (the V6 blow-up).
  uv run --project "$EVALUATOR_DIR" python "$SOLUTION_DIR/scripts/check-llm-endpoint.py" \
    --cache "$SOLUTION_DIR/configs/litellm-config.yaml" >>"$LOG_DIR/preflight.log" 2>&1 || {
    log "FATAL: LLM endpoint preflight failed (reachability, route, or caching); see $LOG_DIR/preflight.log"
    exit 1
  }
  log "Preflight OK: endpoint reachable, every model served, caching live on the primary routes"

  # The internal LiteLLM proxy container reads the EVALUATOR clone's own .env, not
  # ours. If that file still holds the example placeholder (your-litellm:4000), the
  # proxy cannot reach the upstream and EVERY model call 500s while the run silently
  # degrades to fuzzer-only. Mirror the validated upstream creds into the evaluator
  # .env (values never printed); abort loudly if we cannot.
  if SOLUTION_DIR="$SOLUTION_DIR" EVALUATOR_DIR="$EVALUATOR_DIR" \
      python3 - >>"$LOG_DIR/preflight.log" 2>&1 <<'PY'
import os, re, pathlib, sys
def read_env(p):
    d={}
    q=pathlib.Path(p)
    if not q.is_file(): return d
    for line in q.read_text(errors="replace").splitlines():
        m=re.match(r"\s*(?:export\s+)?([A-Z_]+)\s*=\s*(.*)$", line)
        if m:
            v=m.group(2).strip()
            if len(v)>=2 and v[0]==v[-1] and v[0] in "\"'": v=v[1:-1]
            d[m.group(1)]=v
    return d
# The improved Finder uses DeepSeek; the qualification Patcher can use GLM.
required=("DEEPSEEK_API_BASE_URL","DEEPSEEK_API_KEY",
          "LITELLM_UPSTREAM_BASE_URL","LITELLM_UPSTREAM_API_KEY")
sol=read_env(os.path.join(os.environ["SOLUTION_DIR"],".env"))
bad=lambda v: (not v) or ("your-litellm" in v) or v.startswith("replace-with")
if any(bad(sol.get(k,"")) for k in required):
    print("solution .env DeepSeek or organizer LiteLLM creds missing or placeholder"); sys.exit(1)
keys=required
ce=pathlib.Path(os.environ["EVALUATOR_DIR"],".env")
lines=ce.read_text(errors="replace").splitlines() if ce.is_file() else []
seen=set(); out=[]
for line in lines:
    m=re.match(r"\s*(?:export\s+)?([A-Z_]+)\s*=", line)
    if m and m.group(1) in keys:
        out.append(f"{m.group(1)}={sol[m.group(1)]}"); seen.add(m.group(1))
    else:
        out.append(line)
for k in keys:
    if k not in seen: out.append(f"{k}={sol[k]}")
ce.write_text("\n".join(out)+"\n")
print("evaluator .env upstream creds synced from solution .env (values hidden)")
PY
  then
    log "Preflight OK: evaluator LiteLLM upstream synced to the validated endpoint"
  else
    log "FATAL: evaluator LiteLLM upstream still a placeholder; see $LOG_DIR/preflight.log"
    exit 1
  fi
fi

cd "$EVALUATOR_DIR" || exit 1

log "Re-registering submission so CRSBench builds current source, not a snapshot"
uv run crsbench submission validate "$SOLUTION_DIR"  >>"$LOG_DIR/register.log" 2>&1 \
  || { log "FATAL: submission validation failed; see register.log"; exit 1; }
uv run crsbench submission register "$SOLUTION_DIR" \
  --team-id team-01 --registry-dir .run/sanity/registry --force \
  >>"$LOG_DIR/register.log" 2>&1 \
  || { log "FATAL: submission register failed; see register.log"; exit 1; }

uv run crsbench benchmark init --experiment-config "$FINDER_RUN_CFG" \
  >>"$LOG_DIR/build.log" 2>&1 \
  || { log "FATAL: Finder benchmark init failed; see build.log"; exit 1; }
log "Benchmark init complete (build.log)"

run_checked_stage() {
  local stage="$1" config="$2" output="$3" rc
  if uv run crsbench run --local-only --experiment-config "$config" \
    >>"$output" 2>&1; then
    return 0
  else
    rc=$?
  fi
  log "FATAL: $stage runner exited with status $rc; see $(basename "$output"). Campaign stopped before recording an outcome."
  printf 'INCOMPLETE %s runner exited with status %s\n' "$stage" "$rc" >"$LOG_DIR/$stage.status"
  exit "$rc"
}

# ------------------------------------------------------------ stage verifiers
# Echoes "PASS <detail>" or "FAIL <reason>"; never guesses.
verify_finder() {
  local root="$RESULTS/$FINDER_EXP/team-01-finder/$BENCHMARK"
  local trial cpvs all_cpvs="" trial_count=0
  local -a log_roots=()
  while IFS= read -r -d '' trial; do
    trial_count=$((trial_count + 1))
    [ -f "$trial/.success" ] || { echo "FAIL Finder trial has no .success marker: ${trial#"$root"/}"; return; }
    log_roots+=("$trial/output/logs")
    cpvs="$(python3 -c 'import json,sys; m=json.load(open(sys.argv[1])); c=m.get("cpvs_found") or []; print(m.get("harness", "unknown") + ":" + ",".join(c) if c else "")' "$trial/metadata.json" 2>/dev/null)"
    [ -z "$cpvs" ] || all_cpvs="${all_cpvs:+$all_cpvs; }$cpvs"
  done < <(find "$root" -path '*/trial-1' -type d -print0 2>/dev/null)
  [ "$trial_count" -gt 0 ] || { echo "FAIL no Finder trial directory was created"; return; }
  if [ -z "$all_cpvs" ]; then
    if grep -RqiE 'cyber-related safeguards|unable to respond.*Usage Policy' "${log_roots[@]}" 2>/dev/null; then
      echo "FAIL invalid Finder run: Anthropic cyber-safety policy rejection"
      return
    fi
    if grep -RqiE 'usage limit|rate_limit_error|hit your.*limit|too many requests' "${log_roots[@]}" 2>/dev/null; then
      echo "FAIL invalid Finder run: Anthropic account or rate limit"
      return
    fi
    local ledger model_exit
    ledger="$(find "${log_roots[@]}" -path '*/agent/evidence/ledger.jsonl' -type f 2>/dev/null | head -1)"
    model_exit="$(python3 -c "
import json
events=[json.loads(line) for line in open('$ledger')] if '$ledger' else []
failed=[e for e in events if e.get('kind') == 'model' and (e.get('status') == 'failed' or e.get('returncode') not in (None, 0))]
print(failed[-1].get('returncode', 'unknown') if failed else '')" 2>/dev/null)"
    if [ -n "$model_exit" ]; then
      echo "FAIL invalid Finder run: model process failed (exit code $model_exit)"
      return
    fi
    echo "FAIL $trial_count Finder trial(s) completed but validated 0 CPVs"
    return
  fi
  echo "PASS validated CPVs: $all_cpvs"
}

verify_patcher() {
  local root="$RESULTS/$PATCHER_EXP/team-01-patcher/$BENCHMARK"
  local trial line cpv out err marker detail last failure_details=""
  local trial_count=0 valid_total=0
  while IFS= read -r -d '' trial; do
    trial_count=$((trial_count + 1))
    cpv="$(basename "$(dirname "$(dirname "$(dirname "$trial")")")")"
    if [ ! -f "$trial/.success" ]; then
      failure_details="${failure_details:+$failure_details; }$cpv: trial has no .success marker"
      continue
    fi
    line="$(grep 'Completed team-01-patcher on ' "$trial/worker.log" 2>/dev/null | tail -1)"
    if [[ "$line" =~ :[[:space:]]([0-9]+)[[:space:]]patches[[:space:]]produced,[[:space:]]([0-9]+)[[:space:]]verified,[[:space:]]([0-9]+)[[:space:]]valid ]]; then
      if [ "${BASH_REMATCH[3]}" -gt 0 ]; then
        valid_total=$((valid_total + BASH_REMATCH[3]))
        continue
      fi
      detail="$cpv: ${BASH_REMATCH[1]} patches produced, ${BASH_REMATCH[2]} verified, 0 valid"
    else
      detail="$cpv: terminal patch result unknown"
    fi
    out="$trial/output/logs/crs/team-01-patcher/team-01-patcher_patcher.stdout.log"
    err="$trial/output/logs/crs/team-01-patcher/team-01-patcher_patcher.stderr.log"
    marker="$trial/output/logs/crs/team-01-patcher/patcher-runtime.jsonl"
    if [ -s "$marker" ] && grep -q '"event": "no_startup_inputs"' "$marker"; then
      detail="$detail; Patcher found no startup inputs"
    fi
    if [ -f "$out" ] && [ ! -s "$out" ] && [ -f "$err" ] && [ ! -s "$err" ]; then
      detail="$detail; no CRS runtime logs"
    else
      last="$(grep -iE 'error|denied|limit|unauthor|policy' "$err" 2>/dev/null | tail -1)"
      [ -z "$last" ] || detail="$detail; last error: $last"
    fi
    failure_details="${failure_details:+$failure_details; }$detail"
  done < <(find "$root" -path '*/trial-1' -type d -print0 2>/dev/null)
  [ "$trial_count" -gt 0 ] || { echo "FAIL no Patcher trial directory was created"; return; }
  [ -z "$failure_details" ] || { echo "FAIL $failure_details"; return; }
  echo "PASS $valid_total valid patch(es) across $trial_count Patcher trial(s)"
}

# ------------------------------------------------------------ push a bundle
push_stage() {
  local stage="$1" experiment="$2"
  cd "$SOLUTION_DIR" || return 1
  ./scripts/collect-crsbench-evidence.sh \
    --evaluator-dir "$EVALUATOR_DIR" \
    --benchmark "$BENCHMARK" --experiment "$experiment" --stage "$stage" \
    >>"$LOG_DIR/$stage-collect.log" 2>&1 \
    || { log "WARN: evidence collection failed for $stage (see $stage-collect.log)"; }

  if [ "$PUSH" -eq 0 ]; then
    log "Skipping git push for $stage (--no-push)"
    return 0
  fi
  git add -f "submissions/crsbench/$BENCHMARK" >>"$LOG_DIR/$stage-collect.log" 2>&1
  if git diff --cached --quiet; then
    log "Nothing new to commit for $stage"
    return 0
  fi
  git commit -m "docs: record $BENCHMARK $stage results" >>"$LOG_DIR/$stage-collect.log" 2>&1
  git fetch origin main >>"$LOG_DIR/$stage-collect.log" 2>&1
  git merge --no-edit origin/main >>"$LOG_DIR/$stage-collect.log" 2>&1
  if git push origin main >>"$LOG_DIR/$stage-collect.log" 2>&1; then
    log "Pushed $stage evidence"
  else
    log "WARN: push failed for $stage (see $stage-collect.log)"
  fi
  cd "$EVALUATOR_DIR" || return 1
}

# ---------------------------------------------------------------- stage 1+2
log "=== Stage 1/5: Finder run (streaming to finder-run.log) ==="
cd "$EVALUATOR_DIR" || exit 1
bash "$SCRIPT_DIR/archive-failed-trials.sh" \
  "$RESULTS/$FINDER_EXP/team-01-finder/$BENCHMARK/$HARNESS" "$STAMP" \
  >>"$LOG_DIR/retry-archive.log" 2>&1 \
  || { log "FATAL: could not archive the earlier Finder trial; see retry-archive.log"; exit 1; }
run_checked_stage finder "$FINDER_RUN_CFG" "$LOG_DIR/finder-run.log"
if grep -q "Skipping execution - found existing" "$LOG_DIR/finder-run.log"; then
  log "FATAL: CRSBench reused an earlier Finder trial instead of running; nothing recorded or pushed"
  exit 1
fi
FINDER_VERDICT="$(verify_finder)"
log "Finder verdict: $FINDER_VERDICT"
fail_reason "$FINDER_VERDICT" finder

log "=== Stage 2/5: push Finder evidence ==="
push_stage finder "$FINDER_EXP"

# ---------------------------------------------------------------- stage 3+4
PATCHER_VERDICT="SKIPPED not attempted"
case "$FINDER_VERDICT" in
  PASS*)
    if [ "$SKIP_PATCHER" -eq 1 ]; then
      PATCHER_VERDICT="SKIPPED --skip-patcher was set"
      log "$PATCHER_VERDICT"
    elif [ ! -f "$EVALUATOR_DIR/$PATCHER_CFG" ]; then
      PATCHER_VERDICT="SKIPPED $PATCHER_CFG does not exist (generate it, see README block 3)"
      log "$PATCHER_VERDICT"
    else
      log "=== Stage 3/5: Patcher run (streaming to patcher-run.log) ==="
      cd "$EVALUATOR_DIR" || exit 1
      bash "$SCRIPT_DIR/archive-failed-trials.sh" \
        "$RESULTS/$PATCHER_EXP/team-01-patcher/$BENCHMARK/$HARNESS" "$STAMP" \
        >>"$LOG_DIR/retry-archive.log" 2>&1 \
        || { log "FATAL: could not archive the earlier Patcher trial; see retry-archive.log"; exit 1; }
      uv run crsbench benchmark init --experiment-config "$PATCHER_RUN_CFG" \
        >>"$LOG_DIR/build.log" 2>&1 \
        || { log "FATAL: Patcher benchmark init failed; see build.log"; exit 1; }
      run_checked_stage patcher "$PATCHER_RUN_CFG" "$LOG_DIR/patcher-run.log"
      if grep -q "Skipping execution - found existing" "$LOG_DIR/patcher-run.log"; then
        log "FATAL: CRSBench reused an earlier Patcher trial instead of running; nothing recorded or pushed"
        exit 1
      fi
      PATCHER_VERDICT="$(verify_patcher)"
      log "Patcher verdict: $PATCHER_VERDICT"

      log "=== Stage 4/5: push Patcher evidence ==="
      push_stage patcher "$PATCHER_EXP"
    fi
    ;;
  *)
    PATCHER_VERDICT="SKIPPED Finder produced no CPV, so there is nothing to patch"
    log "$PATCHER_VERDICT"
    ;;
esac
fail_reason "$PATCHER_VERDICT" patcher

# ------------------------------------------------------------------ stage 5
log "=== Stage 5/5: auto-update both README tables ==="
# Two tables are kept current from this run: (1) the detailed "Benchmarks —
# Finder and Patcher status" row, rewritten from the live trial artifacts by
# record-run.py; (2) the "Test runs (ledger)" row, appended with per-metric
# source links from the collected submissions/ evidence by append-ledger-row.py.
cd "$SOLUTION_DIR" || exit 1
uv run --project "$EVALUATOR_DIR" python scripts/record-run.py \
    --benchmark "$BENCHMARK" --apply >>"$LOG_DIR/readme-update.log" 2>&1 \
  && log "Benchmarks table row updated" \
  || log "WARN: Benchmarks table update failed; see readme-update.log"
uv run --project "$EVALUATOR_DIR" python scripts/append-ledger-row.py \
    --benchmark "$BENCHMARK" --finder-verdict "$FINDER_VERDICT" \
    --patcher-verdict "$PATCHER_VERDICT" --readme README.md \
    >>"$LOG_DIR/readme-update.log" 2>&1 \
  && log "Ledger row appended" \
  || log "WARN: ledger append failed; see readme-update.log"
if [ "$PUSH" -eq 1 ]; then
  git add README.md >>"$LOG_DIR/readme-update.log" 2>&1
  if git diff --cached --quiet; then
    log "README tables already current - nothing to commit"
  else
    git commit -m "docs: record $BENCHMARK run (ledger + benchmarks table)" \
      >>"$LOG_DIR/readme-update.log" 2>&1
    git fetch origin main >>"$LOG_DIR/readme-update.log" 2>&1
    git merge --no-edit origin/main >>"$LOG_DIR/readme-update.log" 2>&1
    if git push origin main >>"$LOG_DIR/readme-update.log" 2>&1; then
      log "README tables pushed"
    else
      log "WARN: README push failed; see readme-update.log - committed locally"
    fi
  fi
else
  log "Skipping README push (--no-push) - changes are local only"
fi
cd "$EVALUATOR_DIR" || exit 1

{
  echo "# Campaign summary — $BENCHMARK ($STAMP)"
  echo
  echo "| Stage | Verdict |"
  echo "|---|---|"
  echo "| Finder | $FINDER_VERDICT |"
  echo "| Patcher | $PATCHER_VERDICT |"
  echo
  echo "Mode \`$MODE\`, harness \`${HARNESS:-unknown}\`, resource profile \`$RESOURCE_PROFILE\` (${RUN_CPUS} CPUs / ${RUN_MEMORY_GIB}G), configs \`$FINDER_CFG\` / \`$PATCHER_CFG\`."
  echo
  if [ -n "$FINDER_TRIAL" ] && [ -f "$FINDER_TRIAL/metadata.json" ]; then
    echo '## Finder trial facts'
    echo '```'
    python3 -c "
import json
m=json.load(open('$FINDER_TRIAL/metadata.json'))
for k in ('build_time','run_time','cpvs_found','target_cpv_id','build_mode','sanitizer'):
    print(f'{k}: {m.get(k)}')" 2>/dev/null
    echo '```'
    echo
    echo '## Submitted proofs and relaunch rounds'
    echo '```'
    python3 -c "
import json,glob
led=glob.glob('$FINDER_TRIAL/output/logs/crs/*/log_dir/agent/evidence/ledger.jsonl')
for p in led:
    for line in open(p):
        line=line.strip()
        if not line: continue
        r=json.loads(line)
        if r.get('kind')=='proof' and r.get('status')=='submitted':
            f=(r.get('project_frames') or [''])[0]
            print('PROOF', r.get('observed_crash_class'), '|', f, '| claim:', r.get('claim_trace'))
        if r.get('kind')=='model':
            print('ROUND session:', r.get('session_id'), '| timed_out:', r.get('timed_out'))" 2>/dev/null
    for f in "$FINDER_TRIAL"/output/logs/crs/*/log_dir/agent/*stream*.jsonl; do
      [ -f "$f" ] && echo "$(basename "$f"): $(wc -l < "$f") events"
    done
    echo '```'
  fi
  echo
  echo "## Next step"
  echo
  echo "Stage 5 already auto-updated both README tables: the \"Benchmarks -"
  echo "Finder and Patcher status\" row (via record-run.py) and the \"Test runs"
  echo "(ledger)\" row with per-metric source links (via append-ledger-row.py)."
  echo "The human job: name each failure's cause (auth/config/infra vs CRS"
  echo "quality) in the Benchmarks Notes, and add any real bug to"
  echo "docs/CURRENT-GAPS.md. A 0-patch Patcher is a failure, not a blank."
} > "$SUMMARY"

log "Summary written: $SUMMARY"
echo
cat "$SUMMARY"

case "$FINDER_VERDICT::$PATCHER_VERDICT" in
  PASS*::PASS*) log "Campaign complete: Finder PASS, Patcher PASS"; exit 0 ;;
  PASS*::*)     log "Campaign complete: Finder PASS, Patcher not successful"; exit 3 ;;
  *)            log "Campaign complete: Finder did not pass"; exit 4 ;;
esac
