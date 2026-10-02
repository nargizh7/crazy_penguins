"""Bounded independent Claude workers with stable-prefix task packets."""
from __future__ import annotations
import concurrent.futures
import json
import logging
import os
import stat
import time
from pathlib import Path
from crs.src.claude_node import run_recorded_claude
from crs.src.limits import env_int
from crs.src.schemas import validate_record
logger=logging.getLogger("crs.workers")
class WorkerRunner:
    def __init__(self,ctx,stable_prefix:str,max_workers:int|None=None,runner=run_recorded_claude,router=None,cost_ledger=None,roles=None):
        self.ctx=ctx;self.stable_prefix=stable_prefix;self.runner=runner;self.router=router;self.cost_ledger=cost_ledger;self.roles=roles or {}
        self.base_workers=env_int("CRS_WORKERS_BASE",3,1,8)
        self.max_workers=max_workers or env_int("CRS_MAX_WORKERS",5,self.base_workers,12)
        self.last_capacity={"capacity":self.base_workers,"reason":"base"}
        self.pool=concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers,thread_name_prefix="finder-worker")
        self.futures={};self.results=[];self.review_paths={};self.review_candidates={};self.task_packets={};self.cancel=__import__("threading").Event()
        self.execution_meta={}
        self.max_reported_artifacts=env_int("CRS_WORKER_MEASURE_INPUTS",8,1,32)
        self.max_artifact_bytes=env_int("CRS_WORKER_INPUT_MAX_BYTES",4*1024*1024,1,64*1024*1024)
    def active_count(self):return sum(not f.done() for f in self.futures.values())
    def capacity(self,*,open_areas:int,replay_backlog:int,backlog_low_water:int,fuzzer_alive:bool,
                 cost_fraction_left:float,models_ok:bool)->int:
        """Concurrent worker count (R-63): scale past the base only when every gate agrees.

        More workers are justified by more open areas than the base can cover, and
        allowed only while cost, replay backlog, fuzzer health and model canaries
        are all fine. Scaling spreads workers across areas, never onto one bug.
        """
        gates={"fuzzer_healthy":fuzzer_alive,"models_healthy":models_ok,
            "replay_backlog_low":replay_backlog<=backlog_low_water,"cost_headroom":cost_fraction_left>=0.25}
        blocked=[name for name,ok in gates.items() if not ok]
        extra=0 if blocked else max(0,open_areas//self.base_workers-1)
        value=min(self.max_workers,self.base_workers+extra)
        self.last_capacity={"capacity":value,"open_areas":open_areas,
            "reason":("blocked: "+",".join(blocked)) if blocked else ("scaled" if extra else "base")}
        return value
    def _run(self,task):
        packet=validate_record("WorkerTaskPacket",task)
        started=time.monotonic()
        total_budget=max(1.0,float(packet["budget_seconds"]))
        generator_instruction=(f" If this is a seed-generator task, write /work/agent/generators/pending/{packet['id']}.py and atomically create {packet['id']}.py.done." if packet["worker_type"]=="seed-generator" else "")
        if packet["worker_type"]=="input-encoder":
            generator_instruction=f" Write the encoder module and metadata under {packet['output_paths']['encoder_pending']} and create the .py.done marker last."
        role=self.roles.get(packet["worker_type"],self.stable_prefix)
        prompt=(f"DYNAMIC TASK PACKET\n"
            f"worker_type={packet['worker_type']} area_id={packet['area_id']} task_id={packet['id']}\n"
            f"task_packet={json.dumps(packet,sort_keys=True)}\n"
            + ("A confirmed PoV and bounded source excerpt are in crash_review. Compare the observed "
               "sanitizer behavior with the source operation and upstream length or lifetime provenance. "
               "Treat any root-cause explanation as a hypothesis, not a CPV verdict. Spend less effort "
               "on close variants if supported, but explore other paths when evidence is uncertain or "
               "contradictory. Do not discard, suppress, or delay a reproduced PoV. "
               "If you can support a source hypothesis, write a JSON object to "
               f"{packet.get('crash_review',{}).get('review_output_path','')} with fields "
               "candidate_id, reconciliation_status, source_mechanism_hypotheses, "
               "source_refs, and reason. Use unknown when uncertain; never invent evidence.\n"
               if packet.get("crash_review") else "")
            + "Use the installed tools."+generator_instruction+" Write candidate bytes only to the assigned candidate directory; "
            "write non-crashing useful inputs to the seed/corpus area. Do not decide whether a crash is valid.")
        if self.router and not self.router.can_start():
            raise RuntimeError("all configured model canaries failed")
        if self.cost_ledger and not self.cost_ledger.can_start():
            raise RuntimeError("model cost ceiling reached")
        # When the private-model share reaches its soft cap, retain the rest of
        # the $50 Finder ceiling for organizer-supported escalation.
        if packet.get("model_tier")=="cheap" and self.cost_ledger:
            fraction=float(os.environ.get("CRS_MODEL_CHEAP_COST_FRACTION","0.20"))
            if self.cost_ledger.ceiling and self.cost_ledger.spent>=self.cost_ledger.ceiling*fraction:
                packet["model_tier"]="escalation"
        model=self.router.choose_model(packet["worker_type"],packet) if self.router else None
        actual_tier="cheap" if self.router and model==getattr(self.router,"cheap_model",None) else "escalation"
        result=self.runner(prompt,cwd=self.ctx.source_dir,system_prompt=role,
            timeout=max(1,int(total_budget)),
            log_path=self.ctx.agent_work_dir/f"worker-{packet['id']}.jsonl",ledger=self.ctx.ledger,
            phase=packet["worker_type"],worker_id=packet["id"],area_id=packet["area_id"],model=model,cancel_event=self.cancel)
        refusal=bool(self.router and self.router.is_refusal(result))
        if refusal:
            fallback=self.router.fallback(model,packet["worker_type"],packet)
            if fallback:
                remaining=total_budget-(time.monotonic()-started)
                if remaining < 1:
                    if self.router:self.router.record_result(packet["worker_type"],model,result)
                    return result
                result=self.runner(prompt,cwd=self.ctx.source_dir,system_prompt=role,
                    timeout=max(1,int(remaining)),
                    log_path=self.ctx.agent_work_dir/f"worker-{packet['id']}-fallback.jsonl",ledger=self.ctx.ledger,
                    phase=packet["worker_type"],worker_id=packet["id"],area_id=packet["area_id"],model=fallback,cancel_event=self.cancel)
                model=fallback
                actual_tier="cheap" if model==getattr(self.router,"cheap_model",None) else "escalation"
        if self.router:self.router.record_result(packet["worker_type"],model,result)
        accounted_cost=result.total_cost_usd or 0.0
        if self.cost_ledger:
            usage=result.usage or {};estimated=(self.router.estimated_cost(model,usage)
                if self.router and hasattr(self.router,"estimated_cost") else 0.0)
            accounted_cost=estimated if actual_tier=="cheap" and estimated else (result.total_cost_usd or 0)
            self.cost_ledger.record(worker_id=packet["id"],task_type=packet["worker_type"],model=model or result.requested_model or "default",fresh_tokens=usage.get("input_tokens",0)+usage.get("output_tokens",0),cache_read_tokens=usage.get("cache_read_input_tokens",0),cache_write_tokens=usage.get("cache_creation_input_tokens",0),reported_cost=accounted_cost,refusal=refusal,success=not result.is_error)
        self.execution_meta[packet["id"]]={"model":model or result.requested_model or "default",
            "model_tier":actual_tier,"model_attempt":packet.get("model_attempt",1),
            "give_up":bool(self.router and self.router.is_give_up(result)),"usage":result.usage or {},
            "reported_cost":accounted_cost,
            "agent_log":str(self.ctx.agent_work_dir/f"worker-{packet['id']}.jsonl"),
            "model_summary":str(result.text or "")[-1000:]}
        return result
    def launch_or_poll(self,tasks=()):
        completed=[]
        for task_id,future in list(self.futures.items()):
            if future.done():
                try:result=future.result();status="failed" if result.is_error else "completed";error=result.stderr or None
                except BaseException as exc:status="failed";error=str(exc)
                evidence=[];task=self.task_packets.pop(task_id,{})
                meta=self.execution_meta.pop(task_id,{})
                review_path=self.review_paths.pop(task_id,None)
                expected_candidate=self.review_candidates.pop(task_id,None)
                if status=="completed" and review_path is not None:
                    try:
                        info=review_path.lstat()
                        if stat.S_ISREG(info.st_mode) and info.st_size<=16384:
                            review=validate_record("SourceReview",json.loads(review_path.read_text()))
                            if review["candidate_id"]==expected_candidate:
                                evidence.append({"kind":"source_review","path":str(review_path),"review":review})
                    except (OSError,ValueError,TypeError):
                        pass
                artifacts=[];seed_root=task.get("output_paths",{}).get("worker_seeds")
                if seed_root:
                    root=Path(seed_root)
                    try:
                        for path in (sorted(root.iterdir()) if root.is_dir() else []):
                            info=path.lstat()
                            if stat.S_ISREG(info.st_mode) and info.st_size<=self.max_artifact_bytes:
                                artifacts.append(str(path))
                                if len(artifacts)>=self.max_reported_artifacts:break
                    except OSError:
                        pass
                record=validate_record("WorkerResult",{"task_id":task_id,"status":status,
                    "worker_type":str(task.get("worker_type", "")),"area_id":str(task.get("area_id", "")),
                    "target_id":str((task.get("reach_record") or {}).get("target_id", "")),
                    "artifacts":artifacts,"evidence":evidence,"error":error,
                    "model":str(meta.get("model","")),"model_tier":str(meta.get("model_tier",task.get("model_tier",""))),
                    "model_attempt":int(meta.get("model_attempt",task.get("model_attempt",1))),
                    "give_up":bool(meta.get("give_up",False)),"usage":dict(meta.get("usage",{})),
                    "reported_cost":float(meta.get("reported_cost",0.0)),"agent_log":str(meta.get("agent_log","")),
                    "model_summary":str(meta.get("model_summary","")),
                    "candidate_count":len(artifacts),"progress_outcomes":[],"task_packet":task})
                self.results.append(record);completed.append(record)
                del self.futures[task_id]
        launched=0
        for task in tasks:
            if self.active_count()>=self.max_workers or launched>=1:break
            seed_root=task.get("output_paths",{}).get("worker_seeds")
            if seed_root:
                seed_path=Path(seed_root)/task["id"]
                seed_path.mkdir(parents=True,exist_ok=True)
                task["output_paths"]["worker_seeds"]=str(seed_path)
            review=task.get("crash_review") or {}
            if review.get("review_output_path"):
                path=Path(review["review_output_path"])
                path.parent.mkdir(parents=True,exist_ok=True)
                self.review_paths[task["id"]]=path
                self.review_candidates[task["id"]]=review.get("input_sha256")
            self.task_packets[task["id"]]=dict(task)
            self.futures[task["id"]]=self.pool.submit(self._run,task)
            launched+=1
        return completed
    def close(self):self.cancel.set();self.pool.shutdown(wait=True,cancel_futures=True)
