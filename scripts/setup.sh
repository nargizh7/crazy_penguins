#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Usage: scripts/setup.sh [--check]

Initializes the oss-crs submodule when needed and checks the local prerequisites
for the checked-in Finder/Patcher workflows. --check never changes submodule
state.
EOF
}

CHECK_ONLY=false

while (($#)); do
  case "$1" in
    --check)
      CHECK_ONLY=true
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

status=0

note_ok() {
  printf '[ok] %s\n' "$1"
}

note_warn() {
  printf '[warn] %s\n' "$1" >&2
}

note_error() {
  printf '[error] %s\n' "$1" >&2
  status=1
}

source "$ROOT/scripts/load-local-env.sh"
load_litellm_upstream_env "$ROOT"
load_claude_oauth_env "$ROOT"

if ! command -v git >/dev/null 2>&1; then
  note_error 'git is required to initialize and inspect the oss-crs submodule.'
fi

if [[ ! -f "$ROOT/oss-crs/pyproject.toml" ]]; then
  if [[ "$CHECK_ONLY" == true ]]; then
    note_error 'oss-crs is not initialized. Run scripts/setup.sh without --check.'
  elif command -v git >/dev/null 2>&1; then
    printf 'Initializing oss-crs submodule...\n'
    git submodule update --init --recursive oss-crs
  fi
fi

if [[ -f "$ROOT/oss-crs/pyproject.toml" ]]; then
  note_ok 'oss-crs submodule is present.'
else
  note_error 'oss-crs/pyproject.toml is missing.'
fi

if command -v uv >/dev/null 2>&1; then
  note_ok "uv: $(uv --version)"
  if [[ -f "$ROOT/oss-crs/pyproject.toml" ]]; then
    if uv run --project "$ROOT/oss-crs" python - "$ROOT" <<'PY'
from pathlib import Path
import sys

from oss_crs.src.config.crs_compose import CRSComposeConfig
from oss_crs.src.crs_compose import CRSCompose

import tempfile
root = Path(sys.argv[1])
checks = (
    ("finder-claude-code.yaml", "crs-finder-claude-code"),
    ("patcher-claude-code.yaml", "crs-patcher-claude-code"),
)

# This validates both local CRS roots and manifests without cloning, Docker, or
# LLM credentials. A temporary work directory keeps the repository clean.
for compose_name, crs_name in checks:
    compose_file = root / "configs" / compose_name
    config = CRSComposeConfig.from_yaml_file(compose_file)
    assert crs_name in config.crs_entries
    with tempfile.TemporaryDirectory() as work_dir:
        CRSCompose.from_yaml_file(
            compose_file, Path(work_dir), skip_crs_init=True
        )

print("Finder and Patcher compose/manifests parse successfully.")
PY
    then
      note_ok 'Finder and Patcher compose/manifest static checks passed.'
    else
      note_error 'Finder or Patcher compose/manifest static check failed.'
    fi
  fi
else
  note_error 'uv is required. Install Astral uv, then rerun this script.'
fi

if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    note_ok 'Docker daemon is reachable.'
  else
    note_error 'Docker is installed but its daemon is not reachable.'
  fi

  if docker compose version >/dev/null 2>&1; then
    note_ok 'Docker Compose v2 is available.'
  else
    note_error 'Docker Compose v2 is required by oss-crs.'
  fi
else
  note_error 'Docker and Docker Compose v2 are required for build and run phases.'
fi

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker_resources="$(docker info --format '{{.NCPU}} {{.MemTotal}}' 2>/dev/null || true)"
  read -r docker_cpus docker_memory_bytes <<< "$docker_resources"
  if [[ "$docker_cpus" =~ ^[0-9]+$ && "$docker_memory_bytes" =~ ^[0-9]+$ ]]; then
    docker_memory_gib="$(awk -v bytes="$docker_memory_bytes" 'BEGIN { printf "%.1f", bytes / 1073741824 }')"
    if ((docker_cpus < 16)) || ((docker_memory_bytes < 68719476736)); then
      note_warn "Docker exposes ${docker_cpus} CPUs / ${docker_memory_gib}GiB; Block 6 local-fit mode adjusts per-run limits automatically. The official profile requires 16 CPUs / 64G."
    else
      note_ok "Docker exposes ${docker_cpus} CPUs / ${docker_memory_gib}GiB, enough for the official profile."
    fi
  else
    note_warn 'Could not read Docker CPU and memory allocation; Block 6 local-fit mode will check it again before a run.'
  fi
fi

if [[ -n "${LITELLM_UPSTREAM_BASE_URL:-}" && -n "${LITELLM_UPSTREAM_API_KEY:-}" ]]; then
  note_ok 'LiteLLM upstream URL and API key are available for the default workflow.'
elif [[ -n "${LITELLM_UPSTREAM_BASE_URL:-}" || -n "${LITELLM_UPSTREAM_API_KEY:-}" ]]; then
  note_warn 'LiteLLM mode needs both LITELLM_UPSTREAM_BASE_URL and LITELLM_UPSTREAM_API_KEY.'
elif [[ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]]; then
  note_ok 'CLAUDE_CODE_OAUTH_TOKEN is available. Use --auth-mode oauth.'
else
  note_warn 'No LiteLLM upstream credentials or Claude OAuth token were found. Finder/Patcher runs will fail before prepare/build.'
fi

if [[ -n "${DEEPSEEK_API_BASE_URL:-}" && -n "${DEEPSEEK_API_KEY:-}" ]]; then
  note_ok 'Private DeepSeek URL and API key are available for the cheap-first cascade.'
elif [[ -n "${DEEPSEEK_API_BASE_URL:-}" || -n "${DEEPSEEK_API_KEY:-}" ]]; then
  note_warn 'DeepSeek cascade needs both DEEPSEEK_API_BASE_URL and DEEPSEEK_API_KEY.'
else
  note_warn 'Private DeepSeek credentials are absent; use a GLM-only profile or add both values to .env.'
fi

if ((status != 0)); then
  exit "$status"
fi

printf 'Setup checks passed. Use scripts/run-claude-e2e.sh for a local OSS-CRS workflow.\n'
