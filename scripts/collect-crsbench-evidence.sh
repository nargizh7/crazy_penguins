#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
DEFAULT_EVALUATOR_DIR="$ROOT/CRC-Evaluate"

usage() {
  cat <<'EOF'
Usage: scripts/collect-crsbench-evidence.sh --benchmark NAME --experiment NAME --stage finder|patcher [options]

Copies compact CRC-Evaluate evidence into submissions/crsbench/ so it can be
reviewed and force-added to Git without committing the raw .run workdir.

Options:
  --benchmark NAME       CRSBench benchmark name, e.g. afc-mongoose-full-01
  --experiment NAME      Report/experiment name, e.g. team-01-finder-mongoose
  --stage NAME           finder or patcher
  --evaluator-dir DIR    CRC-Evaluate checkout (default: ./CRC-Evaluate)
  --run-id ID            Output ID (default: timestamp-stage)
  --out-dir DIR          Explicit output directory
  -h, --help             Show this help
EOF
}

die() {
  printf 'Error: %s\n' "$1" >&2
  exit 2
}

BENCHMARK=""
EXPERIMENT=""
STAGE=""
EVALUATOR_DIR="$DEFAULT_EVALUATOR_DIR"
RUN_ID=""
OUT_DIR=""

while (($#)); do
  case "$1" in
    --benchmark)
      (($# >= 2)) || die "$1 requires a value"
      BENCHMARK="$2"
      shift
      ;;
    --experiment)
      (($# >= 2)) || die "$1 requires a value"
      EXPERIMENT="$2"
      shift
      ;;
    --stage)
      (($# >= 2)) || die "$1 requires a value"
      STAGE="$2"
      shift
      ;;
    --evaluator-dir)
      (($# >= 2)) || die "$1 requires a directory"
      EVALUATOR_DIR="$2"
      shift
      ;;
    --run-id)
      (($# >= 2)) || die "$1 requires a value"
      RUN_ID="$2"
      shift
      ;;
    --out-dir)
      (($# >= 2)) || die "$1 requires a directory"
      OUT_DIR="$2"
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
[[ -n "$EXPERIMENT" ]] || die '--experiment is required'
[[ "$STAGE" == "finder" || "$STAGE" == "patcher" ]] || die '--stage must be finder or patcher'
[[ -d "$EVALUATOR_DIR" ]] || die "CRC-Evaluate directory does not exist: $EVALUATOR_DIR"

RESULTS="$EVALUATOR_DIR/.run/sanity/team-01/results"
REPORT_DIR="$RESULTS/report-data/$EXPERIMENT"
EXPERIMENT_DIR="$RESULTS/experiment-data/$EXPERIMENT"
[[ -d "$REPORT_DIR" ]] || die "Report directory does not exist: $REPORT_DIR"
[[ -d "$EXPERIMENT_DIR" ]] || die "Experiment directory does not exist: $EXPERIMENT_DIR"

if [[ -z "$RUN_ID" ]]; then
  RUN_ID="$(date +%Y%m%d-%H%M%S)-$STAGE"
fi
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$ROOT/submissions/crsbench/$BENCHMARK/$RUN_ID"
fi

mkdir -p "$OUT_DIR/report-data" "$OUT_DIR/trials"
cp -a "$REPORT_DIR/." "$OUT_DIR/report-data/"

# Preserve the exact local experiment configuration when it follows the
# standard CRC-Evaluate naming convention. It contains no credential values;
# secrets remain environment references resolved only at runtime.
for EXPERIMENT_CONFIG in \
  "$EVALUATOR_DIR/.run/sanity/team-01/$EXPERIMENT.yaml" \
  "$EVALUATOR_DIR/.run/sanity/team-01/${EXPERIMENT#team-01-}.yaml"; do
  if [[ -f "$EXPERIMENT_CONFIG" ]]; then
    cp "$EXPERIMENT_CONFIG" "$OUT_DIR/experiment-config.yaml"
    break
  fi
done

find "$EXPERIMENT_DIR" -name 'trial-*' -type d | sort | while read -r trial; do
  rel="${trial#"$EXPERIMENT_DIR"/}"
  name="$(printf '%s' "$rel" | tr '/ ' '__')"
  dest="$OUT_DIR/trials/$name"
  mkdir -p "$dest"

  for file in worker.log metadata.json; do
    if [[ -f "$trial/$file" ]]; then
      cp "$trial/$file" "$dest/$file"
    fi
  done

  if [[ -f "$trial/povs/snapshot_history.json" ]]; then
    cp "$trial/povs/snapshot_history.json" "$dest/snapshot_history.json"
  fi
  if [[ -f "$trial/povs/pov_store.json" ]]; then
    cp "$trial/povs/pov_store.json" "$dest/pov-store.json"
  fi
  if [[ -f "$trial/llm-usage.json" ]]; then
    cp "$trial/llm-usage.json" "$dest/llm-usage.json"
  fi

  find "$trial" -path '*/log_dir/agent/evidence/ledger.jsonl' -type f \
    -exec sh -c 'cp "$1" "$2/ledger.jsonl"' sh {} "$dest" \;
  find "$trial" -path '*/log_dir/agent/claude_stream*.jsonl' -type f \
    -exec sh -c 'dest=$1; shift; for file do cp "$file" "$dest/$(basename "$file")"; done' \
      sh "$dest" {} +
  # Copy only compact, key-free Finder state summaries; do not bundle the
  # whole agent worktree, source checkout, or Claude configuration directory.
  if [[ "$STAGE" == "finder" ]]; then
    mkdir -p "$dest/finder-state"
    mkdir -p "$dest/agent-logs"
    find "$trial" -path '*/log_dir/agent/worker-task-*.jsonl' -type f -size -2M \
      -exec sh -c 'dest=$1; shift; for file do cp "$file" "$dest/$(basename "$file")"; done' \
        sh "$dest/agent-logs" {} +
    find "$trial" -path '*/log_dir/agent/model-canary-*.jsonl' -type f -size -2M \
      -exec sh -c 'dest=$1; shift; for file do cp "$file" "$dest/$(basename "$file")"; done' \
        sh "$dest/agent-logs" {} +
    find "$trial" -path '*/log_dir/agent/state/model_usage.jsonl' -type f -size -2M \
      -exec sh -c 'cp "$1" "$2/model-usage.jsonl"' sh {} "$dest/agent-logs" \;
    rmdir "$dest/agent-logs" 2>/dev/null || true

    for state_name in stopping_record.json runtime-metrics.json health-latest.json \
      architecture_requirement_coverage.json recon.json found_families.json \
      coverage_frontier.json areas.json hypotheses.json reach_records.json; do
      find "$trial" -path "*/log_dir/agent/state/$state_name" -type f -size -2M \
        -exec sh -c 'cp "$1" "$2/$3"' sh {} "$dest/finder-state" "$state_name" \;
    done
    rmdir "$dest/finder-state" 2>/dev/null || true
  fi

  # Preserve the compact runtime logs that prove why an invalid/failed run
  # stopped. README failure text links to this collected trial directory.
  rm -rf "$dest/runtime-logs"
  mkdir -p "$dest/runtime-logs"
  for file in \
    "$trial/output/logs/docker-compose.stdout.log" \
    "$trial/output/logs/docker-compose.stderr.log"; do
    if [[ -s "$file" ]]; then
      cp "$file" "$dest/runtime-logs/$(basename "$file")"
    fi
  done
  find "$trial/output/logs/crs" -mindepth 2 -maxdepth 2 -type f -name '*.log' -size +0c 2>/dev/null \
    -exec sh -c 'dest=$1; shift; for file do cp "$file" "$dest/$(basename "$file")"; done' \
      sh "$dest/runtime-logs" {} +
  find "$trial/output/logs/crs" -mindepth 2 -maxdepth 4 -type f -name 'patcher-runtime.jsonl' -size +0c 2>/dev/null \
    -exec sh -c 'dest=$1; shift; for file do cp "$file" "$dest/$(basename "$file")"; done' \
      sh "$dest/runtime-logs" {} +
  find "$dest/runtime-logs" -type f -name '*.log' \
    -exec perl -pi -e 's/[ \t]+$//' {} + 2>/dev/null || true
  rmdir "$dest/runtime-logs" 2>/dev/null || true

  if [[ "$STAGE" == "patcher" ]]; then
    # Token usage, recorded by agents/claude_code.py the same way the Finder
    # records it, so the README ledger's P tok column traces to real evidence.
    # The gated runtime (the submitted PATCHER_MODE) writes one record per
    # generation attempt under patch-attempts/attempt-N/agent/state/; the
    # simple path writes a single agent/state/ file. Concatenate every record
    # found (the ledger appender sums fresh_tokens across all lines) so a
    # multi-attempt patch reports its true total, not one attempt.
    mkdir -p "$dest/agent-logs"
    : > "$dest/agent-logs/model-usage.jsonl"
    find "$trial" \( \
        -path '*/log_dir/patch-attempts/attempt-*/agent/state/model_usage.jsonl' \
        -o -path '*/log_dir/agent/state/model_usage.jsonl' \
      \) -type f -size -2M -exec cat {} + >> "$dest/agent-logs/model-usage.jsonl" 2>/dev/null || true
    [[ -s "$dest/agent-logs/model-usage.jsonl" ]] || rm -f "$dest/agent-logs/model-usage.jsonl"
    rmdir "$dest/agent-logs" 2>/dev/null || true
    if [[ -f "$trial/patch_verification_results.json" ]]; then
      cp "$trial/patch_verification_results.json" "$dest/patch-verification-results.json"
    fi
    if [[ -f "$trial/patches/snapshot_history.json" ]]; then
      cp "$trial/patches/snapshot_history.json" "$dest/patch-snapshot-history.json"
    fi
    for dir in \
      "$trial"/output/logs/crs/*/log_dir/patch-evidence \
      "$trial"/output/logs/crs/*/log_dir/patch-attempts; do
      if [[ -d "$dir" ]]; then
        rm -rf "$dest/$(basename "$dir")"
        cp -a "$dir" "$dest/"
        copied="$dest/$(basename "$dir")"
        find "$copied" -type d -name .git -prune -exec rm -rf {} + 2>/dev/null || true
      fi
    done
  fi

  if [[ -d "$trial/output/povs" ]]; then
    rm -rf "$dest/output-povs"
    mkdir -p "$dest/output-povs"
    cp -a "$trial/output/povs/." "$dest/output-povs/"
  fi
  if [[ -d "$trial/output/patches" ]]; then
    rm -rf "$dest/output-patches"
    mkdir -p "$dest/output-patches"
    cp -a "$trial/output/patches/." "$dest/output-patches/"
  fi
done

{
  printf 'benchmark=%s\n' "$BENCHMARK"
  printf 'experiment=%s\n' "$EXPERIMENT"
  printf 'stage=%s\n' "$STAGE"
  printf 'source_results=%s\n' "$RESULTS"
  printf 'collected_at=%s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')"
} > "$OUT_DIR/collection-metadata.txt"

ROOT_PREFIX="$ROOT/"
export ROOT_PREFIX
find "$OUT_DIR" -type f \( \
    -name '*.diff' -o \
    -name '*.html' -o \
    -name '*.json' -o \
    -name '*.jsonl' -o \
    -name '*.log' -o \
    -name '*.md' -o \
    -name '*.yaml' -o \
    -name '*.yml' -o \
    -name '*.txt' \
  \) -exec perl -0pi -e 's/\Q$ENV{ROOT_PREFIX}\E//g' {} + 2>/dev/null || true

ROOT_SLUG="$(printf '%s' "$ROOT" | sed 's#^/##; s#/#-#g')"
if [[ -n "$ROOT_SLUG" ]]; then
  find "$OUT_DIR" -depth -name "$ROOT_SLUG-*" \
    -exec bash -c 'prefix=$1; shift; for path do dir=${path%/*}; base=${path##*/}; new=${base#"$prefix-"}; [[ "$base" == "$new" ]] || mv "$path" "$dir/$new"; done' \
      bash "$ROOT_SLUG" {} +
fi

# `*.log` is gitignored repo-wide, so raw logs never reach Git (V6's analysis
# linked a worker.log that was not committed). Ship them compressed instead;
# path scrubbing above has already run on the plain text.
find "$OUT_DIR" -type f -name '*.log' -exec gzip -9nf {} + 2>/dev/null || true

printf 'Collected compact %s evidence at %s\n' "$STAGE" "$OUT_DIR"
