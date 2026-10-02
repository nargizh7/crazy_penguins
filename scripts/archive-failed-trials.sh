#!/usr/bin/env bash
# Preserve earlier CRSBench trial data before a campaign reruns the trial.
# CRSBench skips any trial that already has a .success or .fail marker, so a
# completed earlier trial (failed OR successful) must be moved aside, or the new
# campaign silently re-reports the old result instead of running.
set -euo pipefail

ROOT="${1:?Usage: archive-failed-trials.sh TRIALS_ROOT RUN_ID}"
RUN_ID="${2:?Usage: archive-failed-trials.sh TRIALS_ROOT RUN_ID}"

[[ -d "$ROOT" ]] || exit 0

find "$ROOT" -type d -name retries -prune -o -type f \( -name .fail -o -name .success \) -print0 |
while IFS= read -r -d '' marker; do
  trial_dir="${marker%/*}"
  [[ -d "$trial_dir" ]] || continue  # already archived via its other marker
  if [[ -e "$trial_dir/.fail" && -e "$trial_dir/.success" ]]; then
    printf 'ERROR: trial has both .fail and .success markers; refusing to archive: %s\n' "$trial_dir" >&2
    exit 1
  fi

  attempt=1
  archive_dir="$trial_dir/retries/attempt-$RUN_ID"
  while [[ -e "$archive_dir" ]]; do
    archive_dir="$trial_dir/retries/attempt-$RUN_ID-$attempt"
    attempt=$((attempt + 1))
  done
  mkdir -p "$archive_dir"

  shopt -s dotglob nullglob
  for item in "$trial_dir"/*; do
    [[ "$item" == "$trial_dir/retries" ]] && continue
    mv "$item" "$archive_dir/"
  done
  shopt -u dotglob nullglob

  printf 'Archived earlier trial before rerun: %s -> %s\n' "$trial_dir" "$archive_dir"
done
