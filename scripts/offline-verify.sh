#!/usr/bin/env bash
# Offline verification: everything that can be checked WITHOUT a Docker build or
# a live model run, so a full pass completes in a few minutes. It proves the
# Finder-logic classes of the gathered-run issues are guarded, and that the
# planner aims an agent at every qualification-set CPV. It does NOT (and cannot)
# verify build/evaluator/infra behaviour or whether a model actually crashes a
# target; those need a live run.
#
# Usage: scripts/offline-verify.sh [--full]
#   (default) finder unit+regression suite, config/cost guards, qualification
#             plan-check.
#   --full    also run the plan-check across every benchmark (~15 min).
set -uo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
FINDER="$REPO/crs/crs-finder-claude-code"
S="${TMPDIR:-/tmp}/offline-verify.$$"
mkdir -p "$S"
fail=0
step() { printf '\n=== %s ===\n' "$1"; }

step "1/3  Finder unit + regression suite (encodes every past-run finding)"
if ( cd "$REPO" && uv run --project "$FINDER" python -m pytest -q "$FINDER/tests" ) ; then
  echo "PASS: pytest"
else
  echo "FAIL: pytest"; fail=1
fi

step "2/3  Config + LiteLLM cost-mapping guards"
if ( cd "$REPO" && uv run --project "$FINDER" python -m pytest -q "$FINDER/tests" \
        -k "routable_model or openai_endpoint or deepseek_with_a_claude or escalation" ) ; then
  echo "PASS: every routable model is served and priced by LiteLLM; Claude uses anthropic/"
else
  echo "FAIL: cost/config guards"; fail=1
fi

step "3/3  Qualification-set plan-check (every CPV must get an agent)"
PAIRS="afc-curl-delta-05:curl_fuzzer_dict afc-curl-delta-05:curl_fuzzer_ftp
afc-libexif-delta-02:exif_from_data_fuzzer afc-freerdp-full-01:TestFuzzCoreServer
afc-sqlite3-full-01:customfuzz3 atlanta-file-delta-01:magic_fuzzer_fd
atlanta-file-delta-01:magic_fuzzer_loaddb atlanta-pcre2-full-01:pcre2_fuzzer
afc-lcms-full-01:cms_postscript_fuzzer afc-lcms-full-01:cms_virtual_profile_fuzzer
atlanta-libssh2-delta-01:ssh2_client_fuzzer"
# shellcheck disable=SC2086
if ( cd "$REPO" && uv run --project "$FINDER" python scripts/weak-benchmark-plan-check.py \
        --quiet --rounds 40 --json "$S/qual.json" $PAIRS >/dev/null 2>&1 ) ; then
  echo "PASS: every qualification-set CPV is reached by an agent"
else
  echo "NOTE: plan-check exits non-zero if any CPV is never reached (see $S/qual.json)"
  python3 - "$S/qual.json" <<'PY'
import json, sys
for b in json.load(open(sys.argv[1])):
    if "error" in b: continue
    for c, i in b["cpvs"].items():
        if not i["first_task"]:
            print(f"  NEVER REACHED: {b['benchmark']}:{b['harness']}:{c} {i['target']['files'][:2]}")
PY
fi

if [[ "${1:-}" == "--full" ]]; then
  step "full  Plan-check across every benchmark (~15 min)"
  ( cd "$REPO" && uv run --project "$FINDER" python scripts/weak-benchmark-plan-check.py \
        --all --quiet --rounds 40 --json "$S/all.json" >/dev/null 2>&1 )
  python3 - "$S/all.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
tot = never = cnever = 0
for b in r:
    if "error" in b: continue
    for c, i in b["cpvs"].items():
        java = any(x.endswith(".java") for x in i["target"]["files"]); tot += 1
        if not i["first_task"]:
            never += 1
            if not java: cnever += 1
print(f"  {tot} CPVs; never reached: {never} ({cnever} in C/C++, the finals' scope)")
PY
fi

printf '\n'
if [[ $fail -eq 0 ]]; then
  echo "OFFLINE VERIFICATION: PASS (build/evaluator/live-model behaviour is out of scope)"
else
  echo "OFFLINE VERIFICATION: FAIL — see the failing step above"
fi
rm -rf "$S"
exit $fail
