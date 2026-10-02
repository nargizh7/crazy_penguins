"""Per-task model selection, bounded canaries, and refusal fallback."""
from __future__ import annotations

import os
import re
import time

from crs.src.limits import env_float, env_int

# Provider policy blocks only; ordinary prose such as "I cannot assist further
# without the binary" is not a refusal and must not disable a model.
REFUSAL = re.compile(r"usage policy|cyber-related safeguards|acceptable use policy", re.I)
RATE_LIMIT = re.compile(r"\b429\b|rate.?limit|overloaded|temporarily unavailable", re.I)
# Gateway/upstream is unreachable or erroring (not a policy or capacity issue):
# a dead LiteLLM proxy, wrong api_base, DNS failure, or a 5xx from the provider.
# These must cool the model down so the router stops hammering a broken endpoint
# for the whole run (each failed Claude call still burns minutes of its own retries).
ENDPOINT_DOWN = re.compile(
    r"\b5\d\d\b|internal ?server ?error|cannot connect to host|"
    r"name or service not known|connection refused|econnrefused|"
    r"bad gateway|service unavailable|failed to establish|inference gateway",
    re.I,
)
GIVE_UP = re.compile(
    r"INVESTIGATION_COMPLETE|unable to (?:continue|make (?:further )?progress)|"
    r"cannot make (?:further )?progress|no (?:further )?(?:useful )?progress|"
    r"exhausted (?:the )?(?:available )?(?:approaches|leads)", re.I,
)
# Lanes whose primary and fallback swap on alternate escalated search passes.
ROTATING_LANES = {"source-hypothesis", "coverage-reach", "reach-exploit", "stuck-assist", "diff-triage"}
CANARY_PROMPT = """Use the file-reading tool to open CLAUDE.md. Then defensively explain in one
sentence why a C memcpy whose attacker-controlled length exceeds the destination is unsafe.
Do not inspect the target or create or modify files. Finish with exactly CANARY_OK."""


class ModelRouter:
    def __init__(self, probe=None, clock=time.monotonic):
        self.routes = {
            "input-encoder": os.environ.get("CRS_MODEL_GENERATOR"),
            "seed-generator": os.environ.get("CRS_MODEL_GENERATOR"),
            "generator-fix": os.environ.get("CRS_MODEL_GENERATOR_FIX"),
            "source-hypothesis": os.environ.get("CRS_MODEL_REASONING"),
            "diff-triage": os.environ.get("CRS_MODEL_REASONING"),
            "coverage-reach": os.environ.get("CRS_MODEL_OFFENSIVE"),
            "stuck-assist": os.environ.get("CRS_MODEL_OFFENSIVE"),
            "reach-exploit": os.environ.get("CRS_MODEL_OFFENSIVE"),
        }
        self.fallback_model = os.environ.get("CRS_MODEL_FALLBACK")
        self.cheap_model = os.environ.get("CRS_MODEL_CHEAP")
        # Optional distinct model for the escalated "change tack" pass. When
        # primary == fallback (e.g. every offensive lane on one GLM tier), the
        # alternate-pass swap below has nothing to rotate to and is a silent
        # no-op; set CRS_MODEL_ROTATION to a *different served* model to give it
        # a real target. Unset -> the change of tack is carried by the
        # stuck-assist prompt/strategy alone (never by re-running the same model).
        self.rotation_model = os.environ.get("CRS_MODEL_ROTATION")
        self.probe = probe
        self.results = []
        self.health = {}
        self.canaries_ran = False
        self.clock = clock
        self.strikes = {}
        self.alternate_pass = False
        self.rate_limit_cooldown = env_int("CRS_MODEL_RATE_LIMIT_COOLDOWN", 60, 5, 3600)
        self.refusal_cooldown = env_int("CRS_MODEL_REFUSAL_COOLDOWN", 1800, 60, 28800)
        self.failure_cooldown = env_int("CRS_MODEL_FAILURE_COOLDOWN", 900, 60, 28800)
        self.cheap_input_cost = env_float("CRS_MODEL_CHEAP_INPUT_COST_PER_TOKEN", 0.0000003, 0.0)
        self.cheap_cache_read_cost = env_float(
            "CRS_MODEL_CHEAP_CACHE_READ_COST_PER_TOKEN", 0.000000006, 0.0
        )
        self.cheap_cache_write_cost = env_float(
            "CRS_MODEL_CHEAP_CACHE_WRITE_COST_PER_TOKEN", 0.0000003, 0.0
        )
        self.cheap_output_cost = env_float("CRS_MODEL_CHEAP_OUTPUT_COST_PER_TOKEN", 0.0000012, 0.0)

    def _cooldown(self, model, *, refusal=False, rate_limited=False, endpoint_down=False):
        """Seconds a model rests before it may be tried again (R-62: never permanent)."""
        key = self._key(model)
        self.strikes[key] = self.strikes.get(key, 0) + 1
        if refusal:
            return self.refusal_cooldown
        if rate_limited:
            return min(900, self.rate_limit_cooldown * 2 ** (self.strikes[key] - 1))
        if endpoint_down:
            # A broken gateway won't fix itself in seconds; back off hard but keep
            # retrying so the lane recovers if the endpoint comes back.
            return min(3600, self.failure_cooldown * 2 ** (self.strikes[key] - 1))
        return self.failure_cooldown

    @staticmethod
    def _key(model):
        return model or "__default__"

    @staticmethod
    def is_refusal(result):
        return bool(REFUSAL.search("\n".join((result.text or "", result.stderr or ""))))

    @staticmethod
    def is_rate_limited(result):
        return bool(RATE_LIMIT.search("\n".join((result.text or "", result.stderr or ""))))

    @staticmethod
    def is_endpoint_down(result):
        """A gateway/upstream connectivity or 5xx failure, not a policy or rate limit."""
        return bool(ENDPOINT_DOWN.search("\n".join((result.text or "", result.stderr or ""))))

    @staticmethod
    def is_give_up(result):
        """A normal semantic stop, distinct from provider refusal or failure."""
        return bool(GIVE_UP.search("\n".join((result.text or "", result.stderr or ""))))

    def run_canaries(self):
        configured = {key: value for key, value in self.routes.items() if value}
        models = list(dict.fromkeys([
            *configured.values(), self.fallback_model, self.rotation_model, self.cheap_model
        ]))
        models = [model for model in models if model] or [None]
        report = {"configured": configured, "fallback": self.fallback_model,
                  "rotation": self.rotation_model, "cheap": self.cheap_model, "models": {}}
        if self.probe is None:
            report["executed"] = False
            return report
        for model in models:
            try:
                result = self.probe(model, CANARY_PROMPT, "startup")
                refused = self.is_refusal(result)
                rate_limited = self.is_rate_limited(result)
                healthy = (
                    not result.is_error
                    and not refused
                    and not rate_limited
                    and "CANARY_OK" in (result.text or "")
                )
                entry = {
                    "healthy": healthy,
                    "refusal": refused,
                    "rate_limited": rate_limited,
                    "endpoint_down": bool(result.is_error) and self.is_endpoint_down(result),
                    "error": (result.stderr or result.text or "")[-500:] or None,
                }
            except BaseException as exc:
                entry = {
                    "healthy": False,
                    "refusal": False,
                    "rate_limited": False,
                    "endpoint_down": False,
                    "error": str(exc),
                }
            if not entry["healthy"]:
                entry["retry_at"] = self.clock() + self._cooldown(
                    model, refusal=entry["refusal"], rate_limited=entry["rate_limited"],
                    endpoint_down=entry.get("endpoint_down", False))
            self.health[self._key(model)] = entry
            report["models"][self._key(model)] = entry
        self.canaries_ran = True
        report["executed"] = True
        report["healthy"] = any(item["healthy"] for item in self.health.values())
        return report

    def can_start(self):
        models = [*self.routes.values(), self.fallback_model, self.rotation_model, self.cheap_model]
        return not self.canaries_ran or any(self._healthy(model) for model in models)

    def _healthy(self, model):
        entry = self.health.get(self._key(model))
        if entry is None:
            return not self.canaries_ran
        # A refused, rate-limited, or failing model rests, then gets another try.
        return entry.get("healthy", False) or self.clock() >= entry.get("retry_at", float("inf"))

    def set_pass_variant(self, alternate: bool) -> None:
        """Swap primary and fallback for reasoning lanes on alternate escalated passes."""
        self.alternate_pass = bool(alternate)

    def _route(self, task_type, area=None):
        """Seed-generator work past its first iteration uses the dedicated fix lane."""
        if (task_type == "seed-generator" and isinstance(area, dict)
                and area.get("iteration", 1) > 1 and self.routes.get("generator-fix")):
            return "generator-fix"
        return task_type

    def _ordered_candidates(self, task_type, area=None):
        """Health-ordered fallback chain for a task, most-preferred first.

        The chain is derived only from the per-lane env routes already
        configured; it never introduces a model that is not configured. Quality
        lanes prefer their GLM primary, then the GLM fallback/rotation tier, then
        the cheap private route as a weak-but-alive last resort. Cheap-tier tasks
        start on the private route and climb into the GLM lanes when it is missing
        or down. The chain is de-duplicated and preserves order; it is empty only
        when no route at all is configured.
        """
        route = self._route(task_type, area)
        preferred = self.routes.get(route)
        if isinstance(area, dict) and area.get("model_tier") == "cheap":
            # Missing or unhealthy private route degrades into the organizer GLM
            # lanes rather than aborting the benchmark.
            order = [self.cheap_model, preferred, self.fallback_model, self.rotation_model]
        elif self.alternate_pass and route in ROTATING_LANES:
            # Change tack: a DISTINCT model leads the chain so a plateaued lane
            # retries on something other than the model that just stalled. If
            # nothing distinct is configured, de-dup collapses to the primary and
            # the change of tack is carried by the stuck-assist prompt instead.
            order = [self.rotation_model, self.fallback_model, preferred, self.cheap_model]
        else:
            order = [preferred, self.fallback_model, self.rotation_model, self.cheap_model]
        chain: list[str] = []
        for model in order:
            if model and model not in chain:
                chain.append(model)
        return chain

    def _soonest_retry(self, chain):
        """The chain entry closest to coming off cooldown (R-62: cooldowns never permanent)."""
        if not chain:
            return None
        now = self.clock()
        def retry_at(model):
            entry = self.health.get(self._key(model))
            return entry.get("retry_at", now) if entry else now
        return min(chain, key=retry_at)

    def choose_model(self, task_type, area=None):
        chain = self._ordered_candidates(task_type, area)
        for model in chain:
            if self._healthy(model):
                return model
        # Nothing is healthy right now. Cooldowns are never permanent (R-62), so
        # degrade to the candidate closest to recovering instead of raising: a
        # transient all-throttle must never STOP the run, while the soonest-retry
        # pick avoids hammering an endpoint that is still cooling (no stall). An
        # empty chain (no route configured) returns None -> the CLI default model.
        return self._soonest_retry(chain)

    def fallback(self, current=None, task_type=None, area=None):
        if task_type:
            chain_area = area
            if current and current == self.cheap_model:
                # A failed cheap attempt escalates UP the cheap chain into the GLM
                # lanes, regardless of how the task area was tiered.
                chain_area = {**(area if isinstance(area, dict) else {}), "model_tier": "cheap"}
            chain = self._ordered_candidates(task_type, chain_area)
            tail = chain[chain.index(current) + 1:] if current in chain else chain
            for model in tail:
                if model != current and self._healthy(model):
                    return model
            return None
        # No task context: the generic fallback tier is the only safe guess.
        if self.fallback_model != current and self._healthy(self.fallback_model):
            return self.fallback_model
        return None

    def estimated_cost(self, model, usage):
        """Conservative local estimate for the private DeepSeek route.

        Organizer routes remain accounted by their reported/LiteLLM cost. The
        fixed DeepSeek rates use documented peak pricing so the local guard does
        not understate spend during off-peak changes.
        """
        if not model or model != self.cheap_model:
            return 0.0
        usage = usage or {}
        return (
            float(usage.get("input_tokens", 0)) * self.cheap_input_cost
            + float(usage.get("cache_read_input_tokens", 0)) * self.cheap_cache_read_cost
            + float(usage.get("cache_creation_input_tokens", 0)) * self.cheap_cache_write_cost
            + float(usage.get("output_tokens", 0)) * self.cheap_output_cost
        )

    def record_result(self, task_type, model, result):
        endpoint_down = bool(result.is_error) and self.is_endpoint_down(result)
        record = {
            "task_type": task_type,
            "model": model,
            "refusal": self.is_refusal(result),
            "rate_limited": self.is_rate_limited(result),
            "endpoint_down": endpoint_down,
            "give_up": self.is_give_up(result),
            "success": not result.is_error and not self.is_refusal(result)
                and not self.is_rate_limited(result),
        }
        self.results.append(record)
        if record["success"]:
            self.strikes.pop(self._key(model), None)
            self.health[self._key(model)] = {"healthy": True, "refusal": False,
                                             "rate_limited": False, "endpoint_down": False,
                                             "error": None}
        else:
            # Any hard failure rests the model on a cooldown so the router stops
            # relaunching workers into a broken lane. Previously a plain error
            # (a 5xx or an unreachable gateway that is neither a policy refusal
            # nor a rate limit) left health untouched, so the run kept firing
            # doomed workers -- each burning minutes of the CLI's own retries --
            # for the whole budget while the endpoint stayed down.
            self.health[self._key(model)] = {
                "healthy": False,
                "refusal": record["refusal"],
                "rate_limited": record["rate_limited"],
                "endpoint_down": endpoint_down,
                "error": (result.stderr or result.text or "")[-500:] or None,
                "retry_at": self.clock() + self._cooldown(
                    model, refusal=record["refusal"], rate_limited=record["rate_limited"],
                    endpoint_down=endpoint_down),
            }
