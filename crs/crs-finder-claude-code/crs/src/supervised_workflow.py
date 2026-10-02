#!/usr/bin/env python3
"""Python-supervised Finder controller; LLMs are bounded workers, not owners."""
from __future__ import annotations
import logging
import os
import sys
import time
from pathlib import Path
from crs.src import prompts
from crs.src.corpus_manager import CorpusManager
from crs.src.claude_node import run_recorded_claude
from crs.src.cost_ledger import CostLedger
from crs.src.coverage_manager import CoverageManager
from crs.src.context_retriever import SourceContextRetriever
from crs.src.discovery_state import DiscoveryState
from crs.src.encoder_manager import EncoderManager
from crs.src.fuzz_supervisor import FuzzSupervisor
from crs.src.generator_manager import GeneratorManager
from crs.src.health import HealthMonitor
from crs.src.limits import env_int
from crs.src.model_router import ModelRouter
from crs.src.playbooks import retrieve as retrieve_playbooks
from crs.src.symbolic import BranchSolver
from crs.src.requirement_coverage import RequirementCoverage
from crs.src.recon import ReconManager
from crs.src.scheduler import FinderScheduler
from crs.src.schemas import atomic_write_json
from crs.src.worker_runner import WorkerRunner
logger=logging.getLogger("crs.supervised")
class SupervisedFinderController:
    def __init__(self,ctx,*,tick_seconds:float=2.0,components=None):
        self.ctx=ctx;state_root=ctx.agent_work_dir/"state"
        # Worker shells inherit this: crs-fuzz/crs-afl then refuse start/stop (R-20).
        os.environ["CRS_FUZZ_LIFECYCLE_OWNER"]="runtime"
        if components is None:
            fuzzers=FuzzSupervisor(ctx.harness,diffs=tuple(ctx.diffs),state_root=state_root)
            state=DiscoveryState(state_root,ctx.harness,ctx.source_dir)
            corpus=CorpusManager(ctx.harness,state_root,fuzzers.use_afl,candidates=ctx.pov_dir)
            coverage=CoverageManager(ctx.harness,ctx.agent_work_dir/"coverage_snapshots")
            generators=GeneratorManager(ctx.agent_work_dir/"generators",corpus,ctx.pov_dir)
            encoders=EncoderManager(ctx.agent_work_dir/"encoders",ctx.harness,corpus)
            scheduler=FinderScheduler(state,ctx.budget)
            context_retriever=SourceContextRetriever(ctx.source_dir,getattr(ctx,"build_id",""))
            recon=ReconManager(ctx.source_dir,state_root,getattr(ctx,"build_id",""))
            role=prompts.load_role("pov-gen",harness=ctx.harness,source_dir=ctx.source_dir)
            cost_ledger=CostLedger(state_root)
            def canary_probe(model,prompt,label):
                slug=(model or "default").replace("/","_")
                result=run_recorded_claude(prompt,cwd=ctx.source_dir,system_prompt="Defensive startup capability check.",
                    timeout=env_int("CRS_MODEL_CANARY_TIMEOUT",120,10,600),log_path=ctx.agent_work_dir/f"model-canary-{slug}.jsonl",
                    ledger=ctx.ledger,phase="model-canary",worker_id=f"canary-{slug}",area_id="startup",model=model,max_retries=0)
                usage=result.usage or {};cost_ledger.record(worker_id=f"canary-{slug}",task_type="model-canary",
                    model=model or result.requested_model or "default",fresh_tokens=usage.get("input_tokens",0)+usage.get("output_tokens",0),
                    cache_read_tokens=usage.get("cache_read_input_tokens",0),cache_write_tokens=usage.get("cache_creation_input_tokens",0),
                    reported_cost=result.total_cost_usd or 0,refusal=ModelRouter.is_refusal(result),success=not result.is_error)
                return result
            router=ModelRouter(canary_probe)
            roles={"input-encoder":prompts.load_agent("encoder-gen",harness=ctx.harness,source_dir=ctx.source_dir),
                "seed-generator":prompts.load_agent("generator-gen",harness=ctx.harness,source_dir=ctx.source_dir),
                "source-hypothesis":prompts.load_agent("pov-gen",harness=ctx.harness,source_dir=ctx.source_dir),
                "diff-triage":prompts.load_agent("diff-triage",harness=ctx.harness,source_dir=ctx.source_dir),
                "coverage-reach":prompts.load_agent("pov-gen-cov",harness=ctx.harness,source_dir=ctx.source_dir),
                "stuck-assist":prompts.load_agent("stuck-assist",harness=ctx.harness,source_dir=ctx.source_dir),
                "reach-exploit":prompts.load_agent("reach-exploit",harness=ctx.harness,source_dir=ctx.source_dir)}
            workers=WorkerRunner(ctx,role,router=router,cost_ledger=cost_ledger,roles=roles)
            health=HealthMonitor(state_root,fuzzers,workers,state=state,router=router,
                cost_ledger=cost_ledger,promoter=ctx.promoter,coverage=coverage)
            components={"fuzzers":fuzzers,"state":state,"corpus":corpus,"coverage":coverage,
                "scheduler":scheduler,"workers":workers,"health":health,"router":router,"cost_ledger":cost_ledger,"generators":generators,"encoders":encoders,"context_retriever":context_retriever,"recon":recon}
        self.__dict__.update(components)
        if not hasattr(self,"router"): self.router=ModelRouter()
        if not hasattr(self,"cost_ledger"): self.cost_ledger=CostLedger(state_root)
        self.tick_seconds=tick_seconds;self.component_failures={};self.started=False;self.encoder_tasks=set()
        self._reviewed_crashes=set();self._imported_worker_seeds=set();self._imported_failed_inputs=set();self.recon_findings=[];self.symbolic=BranchSolver()
        self.requirement_coverage=RequirementCoverage(state_root)
    def _record_coverage(self,name,evidence_path=None):
        try:
            if evidence_path is None:
                self.requirement_coverage.record_controller_step(name)
            else:
                self.requirement_coverage.record("R-57",name,"crs.src.supervised_workflow",evidence_path)
        except Exception as exc:
            self.component_failures["requirement_coverage"]=str(exc)
            logger.warning("requirement coverage evidence unavailable: %s",exc)
    def _safe(self,name,call,*args,default=None,**kwargs):
        try:
            result=call(*args,**kwargs)
        except Exception as exc:
            self.component_failures[name]=str(exc);logger.exception("component %s degraded",name)
            if hasattr(self,"health"):self.health.record_error(name,exc)
            return default
        self._record_coverage(name)
        return result
    def start_core_services(self):
        self._safe("models.canary",self.router.run_canaries)
        self._safe("fuzzers.start",self.fuzzers.start_all)
        if hasattr(self.corpus,"use_afl") and hasattr(self.fuzzers,"afl_active"):
            self.corpus.use_afl=self.fuzzers.afl_active
        self._safe("corpus.boot",self.corpus.import_boot_seeds,self.ctx.seeds)
        offline=0
        if hasattr(self.corpus,"import_offline_corpus"):
            offline=self._safe("corpus.offline",self.corpus.import_offline_corpus,default=0) or 0
        retained=self._safe("corpus.flush",self.corpus.flush_pending,default=0) or 0
        if offline and hasattr(self.corpus,"record_offline_retained"):
            self._safe("corpus.offline-retained",self.corpus.record_offline_retained,retained)
        self._safe("state.boot",self.state.create_initial_areas,self.ctx.diffs)
        if hasattr(self,"recon"):
            findings=self._safe("recon.boot",self.recon.run,default=[]) or []
            self.recon_findings=findings
            if findings:self._safe("state.recon",self.state.ingest_recon,findings)
        if hasattr(self.coverage,"register_targets"):
            self._safe("coverage.targets",self.coverage.register_targets,self.state.areas)
        initial=self._safe("coverage.boot",self.coverage.initial_snapshot,default={}) or {}
        if initial and hasattr(self.state,"apply_coverage"):
            self._safe("state.coverage",self.state.apply_coverage,initial)
        self._safe("health.boot",self.health.write_record,True)
        self.started=True
    def tick_once(self):
        disk_pressure=self._safe("health.disk",self.health.disk_pressure,default=False) if hasattr(self.health,"disk_pressure") else False
        replay_pressure=bool(getattr(getattr(self.ctx,"promoter",None),"raw_backpressure_paused",False))
        if hasattr(self.fuzzers,"set_restart_policy"):
            reason="deadline" if self.ctx.budget.expired() else "disk pressure" if disk_pressure else "replay backlog" if replay_pressure else ""
            self.fuzzers.set_restart_policy(bool(reason),reason)
        self._safe("fuzzers.poll",self.fuzzers.poll)
        if hasattr(self.fuzzers,"set_backpressure") and getattr(self.ctx,"promoter",None):
            self._safe("fuzzers.backpressure",self.fuzzers.set_backpressure,
                bool(getattr(self.ctx.promoter,"raw_backpressure_paused",False)))
        encoded=self._safe("encoders.tick",self.encoders.tick,default=0) if hasattr(self,"encoders") else 0
        generated=self._safe("generators.tick",self.generators.tick,default=0) if hasattr(self,"generators") and not disk_pressure else 0
        worker_root=self.ctx.agent_work_dir/"state"/"worker-seeds"
        worker_seeds=[path for path in worker_root.rglob("*") if path.is_file() and not path.is_symlink() and path not in self._imported_worker_seeds] if worker_root.exists() else []
        if worker_seeds and hasattr(self.corpus,"import_worker_seeds"):
            self._safe("corpus.worker",self.corpus.import_worker_seeds,worker_seeds,default=0)
            self._imported_worker_seeds.update(worker_seeds)
        corpus_growth=self._safe("corpus.flush",self.corpus.flush_pending,default=0)
        if hasattr(self.state,"ingest_reach_updates"): self._safe("reach.ingest",self.state.ingest_reach_updates,self.ctx.agent_work_dir/"reach-updates")
        if hasattr(self.coverage,"register_reach_records"):self.coverage.register_reach_records(self.state.reach_records)
        if hasattr(self.coverage,"register_targets"):self.coverage.register_targets(self.state.areas)
        if encoded or generated or corpus_growth:coverage_summary=self._safe("coverage.tick",self.coverage.maybe_snapshot,"corpus-growth",force=True,default={})
        else:coverage_summary=self._safe("coverage.tick",self.coverage.maybe_snapshot,"cadence",default={})
        if coverage_summary and hasattr(self.state,"apply_coverage"):self._safe("state.coverage",self.state.apply_coverage,coverage_summary)
        for record in self.ctx.ledger.records:
            if record.get("kind")=="proof" and record.get("status") in {"rejected","unresolved"}:
                failed=record.get("input")
                if failed and failed not in self._imported_failed_inputs and hasattr(self.corpus,"import_failed_pov_attempt"):
                    path=Path(failed)
                    if path.is_file() and not path.is_symlink():
                        self._safe("corpus.failed-pov",self.corpus.import_failed_pov_attempt,path,default=False)
                        self._imported_failed_inputs.add(failed)
            if record.get("status")=="submitted":
                if hasattr(self.state,"ingest_replay"):self._safe("state.replay",self.state.ingest_replay,record)
                if hasattr(self.state,"record_submission"):self.state.record_submission(record)
                else:self.state.mark_found(str(record.get("investigation_group",record.get("input_sha256",""))))
        plateau=self._safe("coverage.plateau",self.coverage.is_plateau,default=False) if hasattr(self.coverage,"is_plateau") else False
        model_allowed=self._safe("health.models",self.health.model_work_allowed,default=True) if hasattr(self.health,"model_work_allowed") else True
        capacity=self._safe("workers.capacity",self._worker_capacity,default=3) or 3
        tasks=[] if not model_allowed else (
            self._safe("scheduler",self.scheduler.choose_work,self.workers.active_count(),plateau=plateau,capacity=capacity,default=[])
            if hasattr(self.coverage,"is_plateau") else self._safe("scheduler",self.scheduler.choose_work,self.workers.active_count(),capacity=capacity,default=[]))
        if hasattr(self.scheduler,"pop_pass_events"):
            for event in self.scheduler.pop_pass_events():self._safe("scheduler.pass",self._start_search_pass,event)
        if hasattr(self,"encoders") and self.encoders.needs_work() and not self.encoder_tasks:
            encoder_task=next((task for task in tasks if task["worker_type"]=="seed-generator"),None)
            if encoder_task:
                if hasattr(self.scheduler,"release_generator_attempt"):self.scheduler.release_generator_attempt(encoder_task["area_id"])
                encoder_task["worker_type"]="input-encoder";encoder_task["output_paths"]={"encoder_pending":str(self.encoders.pending)}
                self.encoder_tasks.add(encoder_task["id"])
        summarize=getattr(self.coverage,"summarize_for_worker",lambda _area:{})
        closest=getattr(self.coverage,"closest_input_to",lambda _area:"")
        for task in tasks:
            area=next((item for item in self.state.areas if item["id"]==task["area_id"]),{})
            task_area=dict(area)
            reach_target=str((task.get("reach_record") or {}).get("target_id", ""))
            if reach_target:
                task_area["active_target_id"]=reach_target
                task_area["target_locations"]=sorted(area.get("target_locations",[]),
                    key=lambda item:item.get("id")!=reach_target)
            task["area"]={key:value for key,value in task_area.items()
                if key not in {"recon_findings","target_locations"}}
            task["area"]["recon_findings"]=task_area.get("recon_findings",[])[:8]
            task["area"]["target_locations"]=task_area.get("target_locations",[])[:8]
            playbook_area=dict(area)
            if task.get("reach_record"):
                playbook_area["signals"]=[*playbook_area.get("signals",[]),task["reach_record"].get("suspected_bug_class","")]
            task["playbooks"]=retrieve_playbooks(playbook_area)
            if task["worker_type"] in {"reach-exploit", "stuck-assist"} and task.get("reach_record"):
                cmplog=next((Path(value) for value in task["reach_record"].get("debug_evidence",[])
                    if "cmplog" in str(value).lower() and Path(value).is_file()),None)
                task["symbolic_proposals"]=self._safe("symbolic.propose",
                    self.symbolic.propose_mutations,task["reach_record"],cmplog,default={})
            task["found_families"]=list(self.state.found_families)
            if hasattr(self,"context_retriever"):
                task["source_context"]=self._safe("context.retrieve",
                    self.context_retriever.retrieve,task_area,self.recon_findings,default=[])
            if task["worker_type"] in {"source-hypothesis","coverage-reach"} and hasattr(self,"context_retriever"):
                for record in reversed(self.ctx.ledger.records):
                    if record.get("status")!="submitted":continue
                    digest=record.get("input_sha256")
                    if not digest or digest in self._reviewed_crashes:continue
                    manifestation=record.get("observed_manifestation") or {}
                    if not manifestation:continue
                    excerpts=self._safe("context.crash",self.context_retriever.retrieve_for_crash,
                        manifestation,default=[])
                    if not excerpts:continue
                    task["crash_review"]={"input_sha256":digest,
                        "review_output_path":str(self.ctx.agent_work_dir/"source-reviews"/f"{digest}-{task['id']}.json"),
                        "observed_manifestation":manifestation,
                        "replay_evidence":[run.get("evidence") for run in record.get("runs",[])[:2]
                            if isinstance(run,dict) and run.get("evidence")],
                        "source_context":excerpts,
                        "reconciliation_status":record.get("reconciliation_status","unknown")}
                    self._reviewed_crashes.add(digest)
                    break
            if hasattr(self,"encoders") and self.encoders.script_path.exists():task["encoder_path"]=str(self.encoders.script_path)
            if task["worker_type"]=="seed-generator" and hasattr(self,"generators"):task["generator_feedback"]=self.generators.feedback()
            task["coverage_summary"]=self._safe("coverage.summary",summarize,task["area_id"],default={})
            task["closest_input"]=self._safe("coverage.closest",closest,task_area or task["area_id"],default="")
            if hasattr(self.coverage,"focused_evidence"):
                task["target_evidence"]=self._safe("coverage.focused",self.coverage.focused_evidence,
                    task_area or task["area_id"],default={})
        results=self._safe("workers",self.workers.launch_or_poll,tasks,default=[]) or []
        self._consume_worker_results(results)
        self._finish_tick()

    def _worker_capacity(self):
        if not hasattr(self.workers,"capacity"):return 3
        promoter=getattr(self.ctx,"promoter",None)
        backlog=promoter.raw_backlog() if promoter is not None and hasattr(promoter,"raw_backlog") else 0
        low=getattr(promoter,"raw_backlog_low_water",16)
        ceiling=float(getattr(self.cost_ledger,"ceiling",0.0) or 0.0)
        left=1.0 if ceiling<=0 else max(0.0,(ceiling-float(getattr(self.cost_ledger,"spent",0.0)))/ceiling)
        snapshot=self.fuzzers.snapshot() if hasattr(self.fuzzers,"snapshot") else {}
        alive=bool((snapshot.get("libfuzzer") or {}).get("alive",True))
        return self.workers.capacity(open_areas=len(self.state.open_areas()),replay_backlog=backlog,
            backlog_low_water=low,fuzzer_alive=alive,cost_fraction_left=left,
            models_ok=self.router.can_start() if hasattr(self.router,"can_start") else True)
    def _start_search_pass(self,event):
        """Apply a new search pass: rotate reasoning models and refresh the coverage map."""
        if hasattr(self.router,"set_pass_variant"):self.router.set_pass_variant(event.get("alternate_models",False))
        if event.get("escalated"):
            summary=self._safe("coverage.pass",self.coverage.maybe_snapshot,"pass-escalation",force=True,default={})
            if summary and hasattr(self.state,"apply_coverage"):self._safe("state.coverage",self.state.apply_coverage,summary)
        logger.info("search pass %s started (escalated=%s)",event.get("pass"),event.get("escalated"))
    def _consume_worker_results(self, results):
        for result in results:
            progress_outcomes=result.setdefault("progress_outcomes",[])
            self.encoder_tasks.discard(result["task_id"])
            area=next((item for item in self.state.areas if item["id"]==result.get("area_id")),None)
            if area is not None and hasattr(self.coverage,"measure_generated_input"):
                for artifact in result.get("artifacts",[])[:8]:
                    path=Path(artifact)
                    if not path.is_file() or path.is_symlink():continue
                    measured_area=dict(area)
                    active_target=str(result.get("target_id") or "")
                    if active_target:measured_area["active_target_id"]=active_target
                    progress=self._safe("coverage.worker-input",self.coverage.measure_generated_input,
                        measured_area,path,default={}) or {}
                    outcome=progress.get("outcome") or progress.get("progress_state")
                    if outcome and outcome not in progress_outcomes:progress_outcomes.append(outcome)
                    if progress and hasattr(self.state,"record_target_attempt"):
                        self._safe("state.target-attempt",self.state.record_target_attempt,area["id"],progress)
            for evidence in result.get("evidence",[]):
                if evidence.get("kind")=="source_review":
                    if hasattr(self.state,"apply_source_review"):
                        self._safe("state.source_review",self.state.apply_source_review,evidence["review"])
                    if getattr(self.ctx,"promoter",None) and hasattr(self.ctx.promoter,"apply_source_review"):
                        self._safe("evidence.source_review",self.ctx.promoter.apply_source_review,
                            evidence["review"],evidence.get("path",""))
        if hasattr(self.scheduler,"observe_results"): self._safe("scheduler.results",self.scheduler.observe_results,results)
        return results

    def _finish_tick(self):
        self._safe("state.persist",self.state.persist)
        self._safe("health",self.health.write_record)
        self._safe("metrics",self.write_runtime_metrics)
    def write_runtime_metrics(self):
        proofs=[item for item in self.ctx.ledger.records if item.get("kind")=="proof"]
        counts={status:sum(item.get("status")==status for item in proofs)
            for status in ("submitted","rejected","unresolved","deferred")}
        context=getattr(self,"context_retriever",None)
        recon=getattr(self,"recon",None)
        usage=getattr(self.cost_ledger,"records",[])
        reaches=getattr(self.state,"reach_records",[])
        reach_to_exploit=[max(0.0,float(item["updated_at"])-float(item["created_at"]))
            for item in reaches if item.get("status")=="exploited"
            and isinstance(item.get("created_at"),(int,float))
            and isinstance(item.get("updated_at"),(int,float))]
        cache_read=sum(item.get("cache_read_tokens",0) for item in usage)
        cache_write=sum(item.get("cache_write_tokens",0) for item in usage)
        fresh=sum(item.get("fresh_tokens",0) for item in usage)
        cache_total=fresh+cache_read+cache_write
        record={"build_id":getattr(self.ctx,"build_id",""),"proof_counts":counts,
            "reach_to_exploit_seconds":reach_to_exploit,
            "coverage":getattr(self.coverage,"latest",{}) or {},
            "cache":{"source_hits":getattr(context,"cache_hits",0),
                "source_misses":getattr(context,"cache_misses",0),
                "recon_hits":getattr(recon,"cache_hits",0),
                "recon_misses":getattr(recon,"cache_misses",0),
                "llm_cache_read_tokens":sum(item.get("cache_read_tokens",0) for item in usage),
                "llm_cache_write_tokens":cache_write,
                "llm_cache_reuse_ratio":cache_read/cache_total if cache_total else 0.0},
            "cost_used":getattr(self.cost_ledger,"spent",0.0),
            "fuzzers":self.fuzzers.snapshot(),
            "component_failures":self.component_failures}
        atomic_write_json(self.ctx.agent_work_dir/"state"/"runtime-metrics.json",record,schema="RuntimeMetrics")
        return record
    def should_stop(self):return self.scheduler.should_stop()
    def drain_and_shutdown(self):
        self._safe("workers.close",self.workers.close)
        final_results=self._safe("workers.final_results",self.workers.launch_or_poll,[],default=[]) or []
        self._consume_worker_results(final_results)
        if getattr(self.ctx,"promoter",None) and hasattr(self.ctx.promoter,"flush_evidence_handoffs"):
            self._safe("evidence.flush",self.ctx.promoter.flush_evidence_handoffs)
        self._safe("coverage.final",self.coverage.maybe_snapshot,"shutdown",force=True)
        fuzzer_health=self._safe("fuzzers.snapshot",self.fuzzers.snapshot,default={})
        replay_queue=(self._safe("replay.backlog",self.ctx.promoter.raw_backlog,default=0)
            if getattr(self.ctx,"promoter",None) and hasattr(self.ctx.promoter,"raw_backlog") else 0)
        unresolved=[record["id"] for record in getattr(self.state,"reach_records",[])
            if record.get("status")!="exploited"]
        coverage_plateau=(self._safe("coverage.plateau",self.coverage.is_plateau,default=False)
            if hasattr(self.coverage,"is_plateau") else False)
        coverage_ran=bool(getattr(self.coverage,"latest",{}))
        self._safe("fuzzers.stop",self.fuzzers.stop)
        record={"reason":"internal_budget_exhausted" if self.ctx.budget.expired() else "evaluator_stop",
            "deadline_remaining":self.ctx.budget.remaining(10**9),"cost_used":self.cost_ledger.spent,"open_areas":[a["id"] for a in self.state.open_areas()],
            "closed_areas":[a["id"] for a in self.state.areas if a["status"]=="closed"],"found_families":self.state.found_families,
            "coverage_plateau":coverage_plateau,
            "required_passes_completed":bool(self.started and coverage_ran and getattr(self.scheduler,"completed_passes",[1])),
            "search_passes":list(getattr(self.scheduler,"completed_passes",[])),
            "worker_capacity":dict(getattr(self.workers,"last_capacity",{}) or {}),"fuzzer_health":fuzzer_health,
            "replay_queue":replay_queue,"unresolved_reach_records":unresolved,"component_failures":self.component_failures}
        atomic_write_json(self.ctx.agent_work_dir/"state"/"stopping_record.json",record,schema="StoppingRecord")
        self._record_coverage("stopping_record",self.ctx.agent_work_dir/"state"/"stopping_record.json")
    def run_until_deadline(self):
        self.start_core_services()
        try:
            while not self.should_stop():self.tick_once();time.sleep(self.tick_seconds)
        finally:self.drain_and_shutdown()
def main():
    from crs.src import runtime
    _lvl=getattr(logging,os.environ.get("CRS_LOG_LEVEL","INFO").upper(),logging.INFO)
    logging.basicConfig(level=_lvl,stream=sys.stdout,format="%(asctime)s [%(name)s] %(levelname)s %(message)s")
    runtime.install_sigterm_handler();ctx=runtime.boot()
    try:SupervisedFinderController(ctx).run_until_deadline()
    finally:ctx.close()
if __name__=="__main__":main()
