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


def main() -> int:
    config = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "configs" / "litellm-config.yaml"
    routes = upstream_routes(config)
    if not routes:
        print(f"FAIL: no supported upstream model routes found in {config}")
        return 1
    failed = False
    tested: set[tuple[str, str, str]] = set()
    for route in routes:
        provider, model = route["provider"], route["model"]
        base_env = route.get("base_env", "LITELLM_UPSTREAM_BASE_URL")
        key_env = route.get("key_env", "LITELLM_UPSTREAM_API_KEY")
        base = (os.environ.get(base_env) or dotenv_value(base_env)).rstrip("/")
        key = os.environ.get(key_env) or dotenv_value(key_env)
        optional = base_env.startswith("DEEPSEEK_") or key_env.startswith("DEEPSEEK_")
        if not base or not key:
            if optional:
                print(f"WARN {route['alias']}: {base_env}/{key_env} not set; optional route disabled")
                continue
            print(f"FAIL {route['alias']}: {base_env}/{key_env} not set (put them in the root .env)")
            failed = True
            continue
        identity = (provider, model, base)
        if identity in tested:
            continue
        tested.add(identity)
        print(f"checking {route['alias']} via {base} (key hidden)")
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
            if provider == "anthropic":
                # Exercise the SAME native /v1/messages path Claude Code uses, and require
                # a natural stop. A truncated response (stop_reason=max_tokens) means the
                # model ran away instead of stopping — the failure the openai/ route caused.
                status, body = post(f"{base}/v1/messages", key,
                    {"model": model, "max_tokens": 256,
                     "messages": [{"role": "user", "content": "Reply with exactly OK."}]},
                    headers={"anthropic-version": "2023-06-01", "x-api-key": key})
            else:
                status, body = post(f"{base}/chat/completions", key,
                    {"model": model, "max_tokens": 256,
                     "messages": [{"role": "user", "content": "Reply with OK."}]})
            ok = status == 200 and stopped_naturally(provider, body)
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            print(f"FAIL {provider}/{model}: cannot reach endpoint ({exc})")
            return 1
        if ok:
            print(f"ok   {route['alias']} ({provider}/{model})")
            continue
        failed = True
        detail = body.replace(key, "<key>")[:300].replace("\n", " ")
        print(f"FAIL {route['alias']} ({provider}/{model}): HTTP {status} {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
