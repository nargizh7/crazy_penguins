#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
DEFAULT_EVALUATOR_DIR="$ROOT/CRC-Evaluate"

usage() {
  cat <<'EOF'
Usage: scripts/write-crsbench-patcher-config.sh --benchmark NAME --name EXPERIMENT --finder-experiment EXPERIMENT --harness NAME --cpv ID [options]

Writes a small CRC-Evaluate Patcher config that consumes CPVs from an existing
Finder experiment. Useful when Finder was run with a hand-written config whose
experiment name does not match the generated patcher-<benchmark>.yaml.

Options:
  --benchmark NAME          CRSBench benchmark name
  --name NAME               Patcher experiment name, e.g. team-01-patcher-mongoose
  --finder-experiment NAME  Existing Finder experiment, e.g. team-01-finder-mongoose
  --harness NAME            Harness name, e.g. fuzz
  --cpv ID                  CPV id, e.g. cpv_0
  --mode NAME               full or delta (default: full)
  --config PATH             Output config path relative to CRC-Evaluate
  --evaluator-dir DIR       CRC-Evaluate checkout (default: ./CRC-Evaluate)
  -h, --help                Show this help
EOF
}

die() {
  printf 'Error: %s\n' "$1" >&2
  exit 2
}

BENCHMARK=""
NAME=""
FINDER_EXPERIMENT=""
HARNESS=""
CPV=""
MODE="full"
CONFIG=""
EVALUATOR_DIR="$DEFAULT_EVALUATOR_DIR"

while (($#)); do
  case "$1" in
    --benchmark)
      (($# >= 2)) || die "$1 requires a value"
      BENCHMARK="$2"
      shift
      ;;
    --name)
      (($# >= 2)) || die "$1 requires a value"
      NAME="$2"
      shift
      ;;
    --finder-experiment)
      (($# >= 2)) || die "$1 requires a value"
      FINDER_EXPERIMENT="$2"
      shift
      ;;
    --harness)
      (($# >= 2)) || die "$1 requires a value"
      HARNESS="$2"
      shift
      ;;
    --cpv)
      (($# >= 2)) || die "$1 requires a value"
      CPV="$2"
      shift
      ;;
    --mode)
      (($# >= 2)) || die "$1 requires a value"
      MODE="$2"
      shift
      ;;
    --config)
      (($# >= 2)) || die "$1 requires a path"
      CONFIG="$2"
      shift
      ;;
    --evaluator-dir)
      (($# >= 2)) || die "$1 requires a directory"
      EVALUATOR_DIR="$2"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown option: $1"
      ;;
  esac
  shift
done

[[ -n "$BENCHMARK" ]] || die '--benchmark is required'
[[ -n "$NAME" ]] || die '--name is required'
[[ -n "$FINDER_EXPERIMENT" ]] || die '--finder-experiment is required'
[[ -n "$HARNESS" ]] || die '--harness is required'
[[ -n "$CPV" ]] || die '--cpv is required'
[[ "$MODE" == "full" || "$MODE" == "delta" ]] || die '--mode must be full or delta'
[[ -d "$EVALUATOR_DIR" ]] || die "CRC-Evaluate directory does not exist: $EVALUATOR_DIR"

if [[ -z "$CONFIG" ]]; then
  CONFIG=".run/sanity/team-01/patcher-$BENCHMARK.yaml"
fi

OUT="$EVALUATOR_DIR/$CONFIG"
mkdir -p "$(dirname "$OUT")"

if [[ "$MODE" == "full" ]]; then
  DIFF_ENABLED=false
else
  DIFF_ENABLED=true
fi

cat > "$OUT" <<YAML
experiment:
  name: $NAME
  task: bugfixing
  benchmarks:
    - $BENCHMARK:
        $HARNESS:
          - $CPV
  mode: $MODE

runtime:
  trials: 1
  max_total_time: 10800
  build_timeout: 1500
  run_timeout: 5400
  verify_timeout: 1800
  per_pov_verify_timeout: 300
  snapshot_period: 900
  redis_host: null
  coverage_enabled: false
  rts_enabled: true
  inc_build_enabled: true
  patch_verify_variants: false
  litellm:
    skip: true
  inputs:
    pov:
      enabled: true
      max_variants_per_cpv: 1
      from_experiment_by_crs:
        team-01-patcher: .run/sanity/team-01/results/experiment-data/$FINDER_EXPERIMENT/team-01-finder
    diff:
      enabled: $DIFF_ENABLED

llm_accounting_settle_seconds: 0
benchmarks_root: benchmarks
registry_dir: .run/sanity/registry
oss_fuzz_path: third_party/oss-fuzz
source_mode: pkgs

storage:
  experiment_filestore: .run/sanity/team-01/results/experiment-data
  report_filestore: .run/sanity/team-01/results/report-data

worker:
  jobs: 1
  cores_per_job: 8

resources:
  cores_per_trial: 8
  memory_per_trial: "20G"

crs_compose:
  litellm_config_path: .run/sanity/litellm-config.yaml
  oss_crs_infra:
    shared: true
  team-01-patcher:
    num_cores: 8
    mem_limit: "20G"
    additional_env:
      ANTHROPIC_MODEL: deepseek/deepseek-v4.1-flash
      CLAUDE_CODE_SUBAGENT_MODEL: deepseek/deepseek-v4.1-flash
      ANTHROPIC_DEFAULT_OPUS_MODEL: deepseek/deepseek-v4.1-flash
      ANTHROPIC_DEFAULT_SONNET_MODEL: deepseek/deepseek-v4.1-flash
      ANTHROPIC_DEFAULT_HAIKU_MODEL: deepseek/deepseek-v4.1-flash
      CLAUDE_CODE_EFFORT_LEVEL: high
      CLAUDE_CODE_ALWAYS_ENABLE_EFFORT: "1"
YAML

printf 'Wrote %s\n' "$OUT"
