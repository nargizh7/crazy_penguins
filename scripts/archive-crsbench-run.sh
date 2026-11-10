#!/usr/bin/env bash
# Archive one finished CRSBench Finder -> Patcher run into submissions/.
#
# Layout matches submissions/crsbench-v9-final-round/<benchmark>/run-1/:
#   config/   generated YAMLs, queue.tsv, registry, crs-commit.txt
#   queue/    queue and pair logs (gzipped), queue state
#   finder/trial/  metadata, usage, PoV store, worker.log.gz
#   finder/agent/  state, evidence, prompts, transcripts (tar.gz, nothing size-capped)
#   patcher/  the same for each Patcher trial
#   report/   evaluator reports
# *.log files are gzipped because .gitignore drops *.log (the V8/V9 worker.log
# links are broken for that reason). Corpora, coverage snapshots and build trees
# are left out.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/archive-crsbench-run.sh --results-dir DIR --team NAME --benchmark NAME --out DIR
                                       [--run-root DIR] [--crs-dir DIR]

  --results-dir DIR  The run's results folder (holds experiment-data/ and report-data/),
                     e.g. CRC-Evaluate/.run/finder-v10-libexif/finder-v10/results
  --team NAME        Team id used at registration, e.g. finder-v10
  --benchmark NAME   e.g. afc-libexif-delta-02
  --out DIR          e.g. submissions/crsbench-qualification-v10/afc-libexif-delta-02/run-1
  --run-root DIR     The queue run root (queue.tsv, registry/, queue/), optional
  --crs-dir DIR      The CRS checkout that ran, to record its commit, optional
EOF
}

RESULTS="" TEAM="" BENCH="" OUT="" RUN_ROOT="" CRS_DIR=""
while (($#)); do
  case "$1" in
    --results-dir) RESULTS="$2"; shift 2 ;;
    --team) TEAM="$2"; shift 2 ;;
    --benchmark) BENCH="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --run-root) RUN_ROOT="$2"; shift 2 ;;
    --crs-dir) CRS_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ -n "$RESULTS" && -n "$TEAM" && -n "$BENCH" && -n "$OUT" ]] || { usage >&2; exit 2; }
[[ -d "$RESULTS/experiment-data" ]] || { echo "no experiment-data under $RESULTS" >&2; exit 1; }
[[ ! -e "$OUT" ]] || { echo "refusing to overwrite existing $OUT" >&2; exit 1; }
# Absolute, because the transcript archives are written after a cd into the agent folder.
mkdir -p "$OUT" && OUT="$(cd "$OUT" && pwd -P)"

copy() { [[ -e "$1" ]] && mkdir -p "$2" && cp -a "$1" "$2/"; return 0; }
gzcopy() { [[ -s "$1" ]] && mkdir -p "$2" && gzip -c "$1" > "$2/$(basename "$1").gz"; return 0; }

mkdir -p "$OUT"/{config,queue,report}

# --- config and queue --------------------------------------------------------
if [[ -n "$RUN_ROOT" ]]; then
  copy "$RUN_ROOT/queue.tsv" "$OUT/config"
  [[ -d "$RUN_ROOT/registry" ]] && cp -a "$RUN_ROOT/registry" "$OUT/config/"
  copy "$RUN_ROOT/$TEAM/finder-$BENCH.yaml" "$OUT/config"
  copy "$RUN_ROOT/$TEAM/patcher-$BENCH.yaml" "$OUT/config"
  gzcopy "$RUN_ROOT/queue/queue.run.log" "$OUT/queue"
  [[ -d "$RUN_ROOT/queue/state" ]] && cp -a "$RUN_ROOT/queue/state" "$OUT/queue/"
fi
gzcopy "$RESULTS/$TEAM-$BENCH.run.log" "$OUT/queue"
if [[ -n "$CRS_DIR" ]]; then
  git -C "$CRS_DIR" rev-parse HEAD > "$OUT/config/crs-commit.txt"
  git -C "$CRS_DIR" status --short > "$OUT/config/crs-worktree-status.txt" || true
fi

# --- reports -----------------------------------------------------------------
for report in "$RESULTS"/report-data/"$TEAM"-*-"$BENCH"; do
  [[ -d "$report" ]] && cp -a "$report" "$OUT/report/"
done

# --- one trial -----------------------------------------------------------------
archive_trial() {  # $1 trial-1 dir, $2 destination stage dir
  local trial="$1" dest="$2"
  mkdir -p "$dest/trial"
  for file in metadata.json llm-usage.json ref.diff trial_matrix.json \
              patch_verification_results.json; do
    copy "$trial/$file" "$dest/trial"
  done
  [[ -d "$trial/povs" ]] && cp -a "$trial/povs" "$dest/trial/"
  [[ -d "$trial/output/povs" ]] && mkdir -p "$dest/trial/output-povs" && cp -a "$trial/output/povs/." "$dest/trial/output-povs/"
  [[ -d "$trial/output/patches" ]] && mkdir -p "$dest/trial/output-patches" && cp -a "$trial/output/patches/." "$dest/trial/output-patches/"
  [[ -d "$trial/input-povs" ]] && cp -a "$trial/input-povs" "$dest/trial/"
  gzcopy "$trial/worker.log" "$dest/trial"
  # Service logs (oss-crs/litellm/CRS stdout) are small and explain failures.
  while IFS= read -r log; do
    gzcopy "$log" "$dest/trial/service-logs"
  done < <(find "$trial/output/logs" -maxdepth 3 -type f -name '*.log' -size +0c 2>/dev/null)

  local agent
  agent="$( (find "$trial/output/logs/crs" -maxdepth 4 -type d -path '*log_dir/agent' 2>/dev/null || true) | head -1)"
  # A run stopped by hand never reaches the copy into output/; its agent folder is
  # still in the OSS-CRS work tree (V10 atlanta-file run-1).
  [[ -n "$agent" ]] || agent="$( (find "$trial/oss-crs-workdir" -type d -path '*LOG_DIR/*/agent' 2>/dev/null || true) | head -1)"
  if [[ -n "$agent" ]]; then
    mkdir -p "$dest/agent"
    for item in agent_claude_md.md state evidence reach-updates source-reviews encoders generators; do
      [[ -e "$agent/$item" ]] && cp -a "$agent/$item" "$dest/agent/"
    done
    find "$agent" -maxdepth 1 -name 'model-canary-*.jsonl' -exec cp {} "$dest/agent/" \;
    [[ -d "$agent/claude/projects/-src/memory" ]] && cp -a "$agent/claude/projects/-src/memory" "$dest/agent/claude-memory"
    [[ -s "$agent/telemetry.jsonl" ]] && gzip -c "$agent/telemetry.jsonl" > "$dest/agent/telemetry.jsonl.gz"
    (cd "$agent" && ls worker-task-*.jsonl >/dev/null 2>&1 \
      && tar -czf "$dest/agent/worker-task-jsonl.tar.gz" worker-task-*.jsonl) || true
    (cd "$agent" && [[ -d claude/projects ]] \
      && tar -czf "$dest/agent/claude-sessions-jsonl.tar.gz" --exclude='memory' claude/projects) || true
    [[ -d "$agent/afl" ]] && find "$agent/afl" -maxdepth 1 -type f \( -name '*.log' -o -name '*.json' \) \
      -exec sh -c 'mkdir -p "$2"; gzip -c "$1" > "$2/$(basename "$1").gz"' sh {} "$dest/agent/afl" \;
  fi
  # Patcher attempts: transcripts and verdicts, without build trees.
  local attempts
  attempts="$(find "$trial/output/logs/crs" -maxdepth 4 -type d -name patch-attempts 2>/dev/null | head -1)"
  if [[ -n "$attempts" ]]; then
    mkdir -p "$dest/agent"
    tar -czf "$dest/agent/patch-attempts.tar.gz" -C "$(dirname "$attempts")" \
      --exclude='*/build/*' --exclude='*/src/*' patch-attempts
  fi
}

found=0
while IFS= read -r trial; do
  archive_trial "$trial" "$OUT/finder"; found=$((found + 1))
done < <(find "$RESULTS/experiment-data/$TEAM-finder-$BENCH" -type d -name 'trial-*' 2>/dev/null | sort)
while IFS= read -r trial; do
  cpv="$(basename "$(dirname "$(dirname "$(dirname "$trial")")")")"
  archive_trial "$trial" "$OUT/patcher/$cpv"; found=$((found + 1))
done < <(find "$RESULTS/experiment-data/$TEAM-patcher-$BENCH" -type d -name 'trial-*' 2>/dev/null | sort)
copy "$RESULTS/experiment-data/$TEAM-patcher-$BENCH/trial_matrix.json" "$OUT/patcher"
[[ "$found" -gt 0 ]] || { echo "no trial-* folders for $TEAM / $BENCH" >&2; exit 1; }

# --- safety: nothing secret leaves the VM ----------------------------------------
if grep -rIlE '(^|[^A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}|DEEPSEEK_API_KEY=[^ "$]|LITELLM_UPSTREAM_API_KEY=[^ "$]' "$OUT" 2>/dev/null; then
  echo "WARNING: key-shaped strings found in the files above; redact before committing" >&2
fi
echo "archived $found trial(s) to $OUT ($(du -sh "$OUT" | cut -f1))"
