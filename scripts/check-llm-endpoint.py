#!/usr/bin/env python3
"""Check every configured upstream with its own endpoint and key.

The organizer routes use LITELLM_UPSTREAM_*; the optional private DeepSeek route
uses DEEPSEEK_*. Values come from the environment or root .env, which is parsed
as data rather than executed. Missing optional DeepSeek credentials are warned
about and skipped so the existing organizer-only setup remains usable. Keys are
never printed.

    python3 scripts/check-llm-endpoint.py [configs/litellm-config.yaml]
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
import ssl
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def dotenv_value(name: str) -> str:
    env_file = ROOT / ".env"
    if not env_file.is_file():
        return ""
    value = ""
    for line in env_file.read_text(errors="replace").splitlines():
        match = re.match(rf"\s*(?:export\s+)?{name}\s*=\s*(.*)$", line)
        if match:
            value = match.group(1).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return "" if value.startswith("#") else value


def upstream_routes(config: Path) -> list[dict[str, str]]:
    """Parse the small route subset used by this repository without executing YAML."""
    routes: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in config.read_text().splitlines():
        match = re.match(r"\s*-\s+model_name:\s*(\S+)\s*$", line)
        if match:
            if current and current.get("provider"):
                routes.append(current)
            current = {"alias": match.group(1)}
            continue
        if current is None:
            continue
        match = re.match(r"\s+model:\s*(openai|anthropic)/(\S+)\s*$", line)
        if match:
            current.update(provider=match.group(1), model=match.group(2))
            continue
        match = re.match(r"\s+api_base:\s*os\.environ/([A-Z0-9_]+)\s*$", line)
        if match:
            current["base_env"] = match.group(1)
            continue
        match = re.match(r"\s+api_key:\s*os\.environ/([A-Z0-9_]+)\s*$", line)
        if match:
            current["key_env"] = match.group(1)
    if current and current.get("provider"):
        routes.append(current)
    return routes


def used_models(finder_config: Path) -> set[str]:
    """Model aliases the Finder actually assigns to a lane (CRS_MODEL_* in the config).

    Only these must pass preflight hard checks; spare routes in the LiteLLM config
    (unused tiers, -openai fallbacks) are probed as advisory at most, so a transient
    throttle on a model we never call cannot block an 8-hour run.
    """
    models: set[str] = set()
    try:
        for line in finder_config.read_text().splitlines():
            m = re.match(r"\s*(CRS_MODEL_[A-Z_]*|ANTHROPIC_MODEL):\s*(\S+)\s*$", line)
            if m:
                value = m.group(2).strip().strip('"')
                if "/" in value:  # a model id, not "true"/a number
                    models.add(value)
    except OSError:
        pass
    return models


def post(url: str, key: str, payload: dict, headers: dict | None = None) -> tuple[int, str]:
    base_headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    base_headers.update(headers or {})
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
        headers=base_headers)
    # When the endpoint is a Tailscale IP (100.x.y.z) the TLS cert won't match;
    # traffic is already authenticated/encrypted by WireGuard, so skip verification.
    ctx = None
    if "://100." in url:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(request, timeout=90, context=ctx) as response:
            return response.status, response.read().decode(errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")


def get(url: str, key: str) -> tuple[int, str]:
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            return response.status, response.read().decode(errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")


def stopped_naturally(provider: str, body: str) -> bool:
    """Return true only for a complete, parseable response from the provider."""
    try:
        response = json.loads(body)
    except (TypeError, json.JSONDecodeError):
        return False

    if provider == "anthropic":
        return response.get("stop_reason") in {"end_turn", "stop_sequence"}

    choices = response.get("choices")
    if not isinstance(choices, list) or not choices:
        return False
    first = choices[0]
    return isinstance(first, dict) and first.get("finish_reason") == "stop"


def claude_openai_route_violations(routes: list[dict[str, str]]) -> list[str]:
    """Claude routes that go through the cache-losing openai/ path (the V6 mistake).

    Every primary `anthropic/claude-*` alias must use the native `anthropic/`
    provider so prompt caching survives; only the explicit `-openai` fallback
    aliases may be `openai/`.
    """
    bad = []
    for route in routes:
        alias = route.get("alias", "")
        if alias.startswith("anthropic/claude") and not alias.endswith("-openai"):
            if route.get("provider") != "anthropic":
                bad.append(alias)
    return bad


def cache_reads(provider: str, body: str) -> int | None:
    """Tokens served from cache in a response, or None if the field is absent."""
    try:
        usage = (json.loads(body) or {}).get("usage") or {}
    except (TypeError, json.JSONDecodeError):
        return None
    if provider == "anthropic":
        value = usage.get("cache_read_input_tokens")
        return int(value) if value is not None else None
    details = usage.get("prompt_tokens_details") or {}
    value = details.get("cached_tokens")
    return int(value) if value is not None else None


def cache_probe(base: str, key: str, provider: str, model: str) -> tuple[bool, str]:
    """Send one cache-marked request twice; the second must read from cache."""
    system = "You are a careful assistant. " + " ".join(
        f"Rule {i}: answer briefly and precisely." for i in range(700))
    if provider == "anthropic":
        payload = {"model": model, "max_tokens": 8,
                   "system": [{"type": "text", "text": system,
                               "cache_control": {"type": "ephemeral"}}],
                   "messages": [{"role": "user", "content": "Reply with OK."}]}
        headers = {"anthropic-version": "2023-06-01", "x-api-key": key}
        path = f"{base}/v1/messages"
    else:
        payload = {"model": model, "max_tokens": 8,
                   "messages": [{"role": "system", "content": system},
                                {"role": "user", "content": "Reply with OK."}]}
        headers = None
        path = f"{base}/chat/completions"
    reads = None
    for _ in range(2):
        status, body = post(path, key, payload, headers=headers)
        if status != 200:
            return False, f"HTTP {status}"
        reads = cache_reads(provider, body)
    if reads is None:
        return False, "no cache-token field in response"
    return reads > 0, f"cache_read={reads}"


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    check_cache = "--cache" in sys.argv[1:]
    config = Path(args[0]) if args else ROOT / "configs" / "litellm-config.yaml"
    routes = upstream_routes(config)
    if not routes:
        print(f"FAIL: no supported upstream model routes found in {config}")
        return 1
    violations = claude_openai_route_violations(routes)
    if violations:
        for alias in violations:
            print(f"FAIL {alias}: primary Claude route is on the openai/ path, which "
                  f"drops prompt caching (the V6 regression). Use model: anthropic/...")
        return 1
    # Only the models the Finder assigns to a lane are required; spare config
    # routes are skipped so a throttle on an unused model can't block the run.
    finder_config = ROOT / "configs" / "finder-claude-code.yaml"
    used = used_models(finder_config)
    required = {a for a in used}
    siblings = {f"{a}-openai" for a in used}  # fallback routes: advisory only
    failed = False
    tested: set[tuple[str, str, str]] = set()
    for route in routes:
        alias = route["alias"]
        optional = (route.get("base_env", "LITELLM_UPSTREAM_BASE_URL").startswith("DEEPSEEK_")
                    or route.get("key_env", "LITELLM_UPSTREAM_API_KEY").startswith("DEEPSEEK_"))
        # If the config could not be parsed, fall back to treating every route as
        # required (strict) rather than toothless.
        is_required = (alias in required) if used else True
        # Skip routes the Finder never calls (unused tiers); probe required ones
        # and their -openai fallbacks only.
        if used and not is_required and alias not in siblings:
            continue
        provider, model = route["provider"], route["model"]
        base_env = route.get("base_env", "LITELLM_UPSTREAM_BASE_URL")
        key_env = route.get("key_env", "LITELLM_UPSTREAM_API_KEY")
        base = (os.environ.get(base_env) or dotenv_value(base_env)).rstrip("/")
        key = os.environ.get(key_env) or dotenv_value(key_env)
        if not base or not key:
            if optional or not is_required:
                print(f"WARN {alias}: {base_env}/{key_env} not set; route disabled")
                continue
            print(f"FAIL {alias}: {base_env}/{key_env} not set (put them in the root .env)")
            failed = True
            continue
        identity = (provider, model, base)
        if identity in tested:
            continue
        tested.add(identity)
        print(f"checking {alias} via {base} (key hidden)")
        try:
            # The OpenAI-compatible API exposes /models. DeepSeek's Anthropic
            # base is a Messages-API namespace and does not promise a matching
            # /models endpoint, so validate that route with /v1/messages below.
            if optional and provider == "openai":
                model_status, model_body = get(f"{base}/models", key)
                available = []
                if model_status == 200:
                    available = [item.get("id") for item in json.loads(model_body).get("data", [])
                                 if isinstance(item, dict)]
                if model_status != 200 or model not in available:
                    detail = model_body.replace(key, "<key>")[:300].replace("\n", " ")
                    print(f"FAIL {route['alias']}: /models does not expose {model}: {detail}")
                    failed = True
                    continue
            # A 429 is a transient throttle, not a config error; retry a few times.
            for attempt in range(4):
                if provider == "anthropic":
                    # The SAME native /v1/messages path Claude Code uses; require a
                    # natural stop (a max_tokens truncation = the openai/ run-away).
                    status, body = post(f"{base}/v1/messages", key,
                        {"model": model, "max_tokens": 256,
                         "messages": [{"role": "user", "content": "Reply with exactly OK."}]},
                        headers={"anthropic-version": "2023-06-01", "x-api-key": key})
                else:
                    status, body = post(f"{base}/chat/completions", key,
                        {"model": model, "max_tokens": 256,
                         "messages": [{"role": "user", "content": "Reply with OK."}]})
                if status != 429:
                    break
                time.sleep(3 * (attempt + 1))
            ok = status == 200 and stopped_naturally(provider, body)
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            if is_required:
                print(f"FAIL {alias} ({provider}/{model}): cannot reach endpoint ({exc})")
                failed = True
            else:
                print(f"WARN {alias} ({provider}/{model}): cannot reach endpoint ({exc})")
            continue
        if not ok:
            detail = body.replace(key, "<key>")[:200].replace("\n", " ")
            # Throttling clears on its own and the router falls back at runtime, so a
            # 429 never blocks the run; a non-429 error blocks only a required model.
            if status == 429:
                print(f"WARN {alias} ({provider}/{model}): throttled (HTTP 429) {detail}")
            elif is_required:
                failed = True
                print(f"FAIL {alias} ({provider}/{model}): HTTP {status} {detail}")
            else:
                print(f"WARN {alias} ({provider}/{model}): HTTP {status} {detail}")
            continue
        if check_cache:
            # Caching is REQUIRED on a primary Claude route the Finder uses (the V6
            # regression was exactly this going silently off); else it is advisory.
            primary_claude = is_required and alias.startswith("anthropic/claude")
            cached, detail = cache_probe(base, key, provider, model)
            if cached:
                print(f"ok   {alias} ({provider}/{model}) — caching on ({detail})")
            elif primary_claude:
                failed = True
                print(f"FAIL {alias} ({provider}/{model}): caching off ({detail}); "
                      f"an uncached run repeats the V6 cost blow-up")
            else:
                print(f"WARN {alias} ({provider}/{model}): caching not confirmed ({detail})")
            continue
        print(f"ok   {alias} ({provider}/{model})")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
