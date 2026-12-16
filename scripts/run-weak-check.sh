#!/usr/bin/env bash
# Time-boxed Finder-only runs on the benchmarks the qualification Finder did
# worst on. Each run uses the official experiment settings (snapshot_period
# 900, $50 LiteLLM budget, pov_early_stop, the benchmark's real mode and
# sanitizer, a full target build) except the time box and this machine's cores
# and memory. Results are archived under
# submissions/crsbench-qualification-v10/<benchmark>/weak-check-<stamp>/.
#
# Run scripts/weak-benchmark-plan-check.py first: it checks offline, in
# seconds, that the plan reaches each missed CPV's code.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/run-weak-check.sh [--minutes N] [--cores N] [--mem SIZE] [--dry-run] [BENCHMARK ...]

  --minutes N  Finder run_timeout in minutes (default 60)
  --cores N    cores for the trial (default 10, this Mac's Docker limit)
  --mem SIZE   memory for the trial (default 26G)
  --dry-run    write the configs and print the commands, run nothing
  BENCHMARK    any of: atlanta-pcre2-full-01 afc-sqlite3-full-01
               atlanta-libssh2-delta-01 atlanta-file-delta-01 (default: all four)

Needs ../.env with the DeepSeek key, as for any local crsbench run.
EOF
}

MINUTES=60 CORES=10 MEM=26G DRY=0 ESCALATE=0 PICKED=()
while (($#)); do
  case "$1" in
    --minutes) MINUTES="$2"; shift 2 ;;
    --cores) CORES="$2"; shift 2 ;;
    --mem) MEM="$2"; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    --escalate) ESCALATE=1; shift ;;  # run real Sonnet escalation (spends Claude credits)
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    *) PICKED+=("$1"); shift ;;
  esac
done

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
EVAL="$REPO/CRC-Evaluate"
TEMPLATE_RUN="$EVAL/.run/finder-v10-file"   # registry + LiteLLM config of the official-config run
STAMP=$(date +%Y%m%d-%H%M)

# benchmark  harness  mode  sanitizer  (the CPVs each run is meant to recover)
TABLE=$(cat <<'EOF'
atlanta-pcre2-full-01 pcre2_fuzzer full undefined cpv_2
afc-sqlite3-full-01 customfuzz3 full address cpv_0,cpv_1
atlanta-libssh2-delta-01 ssh2_client_fuzzer delta address cpv_0,cpv_1
atlanta-file-delta-01 magic_fuzzer_loaddb delta address cpv_1,cpv_2,cpv_3
afc-libexif-delta-02 exif_from_data_fuzzer delta address cpv_0
EOF
)
((${#PICKED[@]})) || PICKED=($(awk '{print $1}' <<<"$TABLE"))

for bench in "${PICKED[@]}"; do
  read -r _ harness mode sanitizer wanted < <(awk -v b="$bench" '$1 == b' <<<"$TABLE") \
    || { echo "unknown benchmark $bench" >&2; exit 2; }
  run=".run/weak-check/$bench-$STAMP"
  mkdir -p "$EVAL/$run/registry" "$EVAL/$run/finder-v10"
  cp "$TEMPLATE_RUN/registry/finder-v10-finder.yaml" "$EVAL/$run/registry/"
  # The canonical LiteLLM config (serves+prices claude-sonnet-4-6 for escalation),
  # not the stale generated copy under .run/.
  cp "$REPO/configs/litellm-config.yaml" "$EVAL/$run/"
  diff_enabled=$([[ $mode == delta ]] && echo true || echo false)
  config="$run/finder-v10/finder-$bench.yaml"
  cat >"$EVAL/$config" <<EOF
experiment:
  name: finder-v10-finder-$bench
  task: bugfinding
  benchmarks:
    - $bench:
        - "$harness"
  mode: $mode
  sanitizers: [$sanitizer]
runtime:
  trials: 1
  max_total_time: 76800
  build_timeout: 21600
  run_timeout: $((MINUTES * 60))
  verify_timeout: 14400
  per_pov_verify_timeout: 300
  snapshot_period: 900
  redis_host: null
  pov_early_stop: true
  coverage_enabled: false
  litellm:
    mode: internal
    tracking_enabled: true
    cost_budget: 50
  inputs:
    diff:
      enabled: $diff_enabled

llm_accounting_settle_seconds: 0
benchmarks_root: benchmarks
registry_dir: $run/registry
oss_fuzz_path: third_party/oss-fuzz
source_mode: pkgs

storage:
  experiment_filestore: $run/finder-v10/results/experiment-data
  report_filestore: $run/finder-v10/results/report-data

worker:
  jobs: 1
  cores_per_job: $CORES

resources:
  cores_per_trial: $CORES
  memory_per_trial: "$MEM"

crs_compose:
  litellm_config_path: $run/litellm-config.yaml
  oss_crs_infra:
    shared: true
  finder-v10-finder:
    num_cores: $CORES
    mem_limit: "$MEM"
    additional_env:
      CLAUDE_CODE_OAUTH_TOKEN: ""
      # Test runs reserve the paid Claude credits for the finals: the escalation
      # model is still canaried (we confirm it is callable and good-to-go) but no
      # escalation session runs, so the benchmark executes on DeepSeek only.
      # --escalate flips this to run real Sonnet escalation for an assessment.
      CRS_ESCALATION_CANARY_ONLY: "__CANARY_ONLY__"
EOF
  co=$([[ $ESCALATE -eq 1 ]] && echo false || echo true)
  sed -i.bak "s/__CANARY_ONLY__/$co/" "$EVAL/$config" && rm -f "$EVAL/$config.bak"
  echo "== $bench/$harness ($mode, $sanitizer, ${MINUTES} min): wants $wanted"
  echo "   config: CRC-Evaluate/$config"
  ((DRY)) && continue

  (cd "$EVAL" && set -a && source "$REPO/.env" && set +a \
    && uv run crsbench run --local-only --experiment-config "$config" >"$run/run.log" 2>&1) \
    || echo "   crsbench exited non-zero; see CRC-Evaluate/$run/run.log"
  "$REPO/scripts/archive-crsbench-run.sh" --results-dir "$EVAL/$run/finder-v10/results" \
    --team finder-v10 --benchmark "$bench" --run-root "$EVAL/$run" \
    --crs-dir "$REPO/crs/crs-finder-claude-code" \
    --out "$REPO/submissions/crsbench-qualification-v10/$bench/weak-check-$STAMP" \
    || echo "   archive failed; results stay in CRC-Evaluate/$run"
  store=$(find "$EVAL/$run/finder-v10/results" -name pov_store.json | head -1)
  if [[ -n $store ]]; then
    python3 - "$store" "$wanted" <<'PY'
import json, sys
found = sorted(json.load(open(sys.argv[1])).get("cpv_to_first_pov") or {})
print(f"   CPVs found: {found or 'none'}; wanted: {sys.argv[2]}")
PY
  fi
done
