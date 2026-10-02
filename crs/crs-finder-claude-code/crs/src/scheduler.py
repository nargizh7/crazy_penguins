"""Breadth-first, evidence-gated work scheduling organised as search passes.

A pass visits every eligible open area once, highest priority first (R-25/R-26).
Areas that already produced a submitted crash family are held back so effort
moves to orthogonal families, but they are revisited on every third pass and on
escalated passes so sibling CPVs in the same function are not starved (R-31).
When a pass ends with coverage plateaued and no new crash family, the next pass is
escalated: set-aside areas reopen, generators may be rewritten, reasoning lanes
switch model, and coverage is refreshed. The scheduler never stops the run on
its own; only the budget (or the evaluator) ends it (R-57).
"""
from __future__ import annotations
import collections
import hashlib
import itertools
import json
import time
from crs.src.limits import env_bool, env_int
from crs.src.schemas import atomic_write_json
class FinderScheduler:
    def __init__(self,state,budget):
        self.state=state;self.budget=budget;self._ids=itertools.count(1);self._reach_tasks={};self.generator_attempts=collections.Counter();self.max_generator_iterations=env_int("CRS_GENERATOR_IMPROVE_ITERATIONS",4,1,5)
        self.round_seconds=env_int("CRS_ROUND_SECONDS",1800,60,7200)
        self.revisit_every=env_int("CRS_FOUND_FAMILY_REVISIT_PASSES",3,1,20)
        self._kind_cycle=iter(());self._kind_mode=None
        self.plateau_assists=0;self.max_plateau_assists=env_int("CRS_PLATEAU_ASSIST_MAX",2,0,10)
        self._whole_harness_sent=False;self._work_batches=0
        self.pass_index=0;self.pass_visited=set();self.pass_escalated=False
        self.pass_started=time.monotonic();self.pass_found_at_start=len(state.found_families)
        self.completed_passes=[];self.pass_events=[]
        self._pass_plateau=False
        self.cascade_enabled=env_bool("CRS_MODEL_CASCADE",False)
        self.cheap_attempt_seconds=env_int("CRS_MODEL_CHEAP_ATTEMPT_SECONDS",900,60,7200)
        self.escalation_reserve_seconds=env_int("CRS_MODEL_ESCALATION_RESERVE_SECONDS",14100,0,28800)
        self._cascade_attempts=collections.Counter();self._escalations=collections.deque()
        self._task_keys={}
        self._cascade_state=self.state.root/"model-cascade.json"
        self._cascade_events=self.state.root/"model-cascade.jsonl"
        self._load_cascade_state()
    def _load_cascade_state(self):
        if not self.cascade_enabled:return
        try:
            data=json.loads(self._cascade_state.read_text())
            self._cascade_attempts.update({str(k):int(v) for k,v in data.get("attempts",{}).items()})
            self._escalations.extend(item for item in data.get("pending_escalations",[]) if isinstance(item,dict))
        except (OSError,ValueError,TypeError):pass
    def _persist_cascade(self,event=None):
        if not self.cascade_enabled:return
        atomic_write_json(self._cascade_state,{"attempts":dict(self._cascade_attempts),
            "pending_escalations":list(self._escalations),"updated_at":time.time()})
        if event:
            try:
                with self._cascade_events.open("a") as stream:stream.write(json.dumps(event,sort_keys=True)+"\n")
            except OSError:pass
    @staticmethod
    def _cascade_key(task):
        return "|".join((str(task.get("worker_type","")),str(task.get("area_id","")),
            str((task.get("reach_record") or {}).get("target_id",""))))
    @staticmethod
    def _classify_result(result):
        outcomes=set(result.get("progress_outcomes",[]))
        progressed=bool(outcomes & {"target_reached","closer","new_coverage_elsewhere"}) \
            or any(item.get("kind")=="source_review" for item in result.get("evidence",[]))
        outcome=("tool_failure" if result.get("status")!="completed" else
            "give_up" if result.get("give_up") else
            "progress" if progressed else
            "duplicate" if "duplicate" in outcomes else "no_progress")
        return outcome,outcomes
    def _assign_tier(self,task,*,force_escalation=False):
        if not self.cascade_enabled:return task
        key=self._cascade_key(task);self._task_keys[task["id"]]=key
        cheap_eligible=task["worker_type"] in {"seed-generator","source-hypothesis","diff-triage","coverage-reach"}
        cheap=cheap_eligible and not force_escalation and self._cascade_attempts[key]==0 \
            and self.budget.remaining(10**9)>self.escalation_reserve_seconds+60
        task["model_tier"]="cheap" if cheap else "escalation"
        self._cascade_attempts[key]+=1
        task["model_attempt"]=self._cascade_attempts[key]
        if cheap:task["budget_seconds"]=min(task["budget_seconds"],self.cheap_attempt_seconds)
        packet_digest=hashlib.sha256(json.dumps(task,sort_keys=True,default=str).encode()).hexdigest()
        self._persist_cascade({"kind":"scheduled","task_id":task["id"],"key":key,
            "model_tier":task["model_tier"],"attempt":task["model_attempt"],
            "input_evidence_digest":packet_digest,"timestamp":time.time()})
        task["input_evidence_digest"]=packet_digest
        return task
    def _pop_escalation(self):
        if not self._escalations:return None
        prior=self._escalations.popleft();task={"id":f"task-{next(self._ids):06d}",
            "worker_type":prior["worker_type"],"area_id":prior["area_id"],
            "budget_seconds":min(self.round_seconds,self.budget.remaining(self.round_seconds)),
            "output_paths":self._outputs(),"prior_attempt":prior.get("summary",{})}
        if prior.get("reach_record"):task["reach_record"]=prior["reach_record"]
        return self._assign_tier(task,force_escalation=True)
    def _outputs(self):
        root=self.state.root.parent
        return {"reach_updates":str(root/"reach-updates"),
            "worker_seeds":str(root/"worker-seeds")}
    def _next_kind(self):
        delta=any(area.get("kind","").startswith("delta-") for area in self.state.areas)
        if self._kind_mode is not delta:
            self._kind_mode=delta;self._kind_cycle=iter(())
        try:return next(self._kind_cycle)
        except StopIteration:
            # Deterministic 20-slot form of the 5/45/50 delta and 5/35/60
            # full-campaign mix. Interleave source and coverage work so neither
            # lane monopolizes a long run; keep one generator slot per cycle.
            source=9 if delta else 7;coverage=10 if delta else 12
            total=source+coverage
            sequence=["seed-generator"]
            sequence.extend("coverage-reach" if (index+1)*coverage//total>index*coverage//total
                else "source-hypothesis" for index in range(total))
            self._kind_cycle=iter(sequence)
            return next(self._kind_cycle)
    def _include_found(self)->bool:
        return self.pass_escalated or (self.pass_index+1)%self.revisit_every==0
    def _eligible(self,areas):
        fresh=[area for area in areas if area["status"]!="deprioritized"]
        if self._include_found() or not fresh:return areas
        return fresh
    def _finish_pass(self,plateau:bool)->None:
        """Close the current pass and decide whether the next one escalates."""
        new_families=len(self.state.found_families)-self.pass_found_at_start
        escalate=bool(plateau) and new_families<=0
        record={"pass":self.pass_index,"escalated":self.pass_escalated,
            "areas_visited":len(self.pass_visited),"new_families":new_families,
            "coverage_plateau":bool(plateau),"seconds":round(time.monotonic()-self.pass_started,1),
            "next_escalated":escalate,"timestamp":time.time()}
        self.completed_passes.append(record)
        try:
            with (self.state.root/"passes.jsonl").open("a") as stream:
                stream.write(json.dumps(record,sort_keys=True)+"\n")
        except OSError:
            pass
        self.pass_index+=1;self.pass_visited=set();self.pass_escalated=escalate
        self.pass_started=time.monotonic();self.pass_found_at_start=len(self.state.found_families)
        if escalate:
            # A fresh angle: new generators, rotated reasoning models, refreshed coverage.
            self.generator_attempts.clear();self.plateau_assists=0
        self.pass_events.append({"kind":"pass-started","pass":self.pass_index,"escalated":escalate,
            "alternate_models":escalate and self.pass_index%2==1})
    def pop_pass_events(self):
        events,self.pass_events=self.pass_events,[]
        return events
    def _next_area(self,areas,plateau:bool):
        for _ in range(2):
            eligible=[area for area in self._eligible(areas) if area["id"] not in self.pass_visited]
            if eligible:
                area=eligible[0]  # open_areas() is already sorted by priority
                self.pass_visited.add(area["id"])
                return area
            self._finish_pass(plateau)
        return areas[0]
    def choose_work(self,active:int=0,*,plateau:bool=False,capacity:int=3):
        all_areas=self.state.open_areas()
        areas=[area for area in all_areas if area.get("kind")!="whole-harness"] or all_areas
        if not areas or active>=capacity:return []
        tasks=[]
        while self._escalations and active+len(tasks)<capacity:
            tasks.append(self._pop_escalation())
        if self._work_batches and not self._whole_harness_sent and self.budget.remaining(10**9)<=2*self.round_seconds:
            whole=next((area for area in all_areas if area.get("kind")=="whole-harness"),None)
            if whole:
                tasks.append(self._assign_tier({"id":f"task-{next(self._ids):06d}","worker_type":"coverage-reach",
                    "area_id":whole["id"],"budget_seconds":min(self.round_seconds,self.budget.remaining(self.round_seconds)),
                    "output_paths":self._outputs()}))
                self._whole_harness_sent=True
        reach=next((record for record in self.state.open_reach_records() if record["status"]=="open"),None)
        if reach and active+len(tasks)<capacity:
            reach["status"]="active";self.state.persist()
            task_id=f"task-{next(self._ids):06d}";self._reach_tasks[task_id]=reach["id"]
            # Exact target coverage drives a two-stage lane. Unreached operations get
            # one focused reach task; once covered, the existing exploit worker tests
            # the operation for a reproducible sanitizer crash.
            worker_type=("coverage-reach" if "target_reached" in reach and
                reach.get("target_reached") is not True else "reach-exploit")
            tasks.append(self._assign_tier({"id":task_id,"worker_type":worker_type,"area_id":reach["area_id"],
                "budget_seconds":min(self.round_seconds,self.budget.remaining(self.round_seconds)),
                "output_paths":self._outputs(),"reach_record":reach}))
        # The re-steer interval (CRS_ROUND_SECONDS) is a re-planning cadence, not a limiter:
        # a long pass is closed so priorities and escalation are re-evaluated.
        if self.pass_visited and time.monotonic()-self.pass_started>=self.round_seconds:
            self._finish_pass(plateau)
        for _ in range(capacity-active-len(tasks)):
            kind=self._next_kind()
            area=self._next_area(areas,plateau)
            if kind=="seed-generator" and self.generator_attempts[area["id"]]>=self.max_generator_iterations:kind="coverage-reach"
            task_kind="diff-triage" if kind=="source-hypothesis" and area.get("kind")=="delta-feature" else kind
            if plateau and kind=="coverage-reach" and self.plateau_assists<self.max_plateau_assists:
                task_kind="stuck-assist";self.plateau_assists+=1
            task={"id":f"task-{next(self._ids):06d}","worker_type":task_kind,"area_id":area["id"],
                "budget_seconds":min(self.round_seconds,self.budget.remaining(self.round_seconds)),"output_paths":self._outputs(),
                "search_pass":self.pass_index,"escalated_pass":self.pass_escalated}
            if kind=="seed-generator":self.generator_attempts[area["id"]]+=1;task["iteration"]=self.generator_attempts[area["id"]]
            tasks.append(self._assign_tier(task))
        if tasks:self._work_batches+=1
        return tasks
    def release_generator_attempt(self,area_id):
        if self.generator_attempts[area_id]>0:self.generator_attempts[area_id]-=1
    def observe_results(self,results):
        for result in results:
            reach_id=self._reach_tasks.pop(result["task_id"],None)
            if reach_id:
                for record in self.state.reach_records:
                    if record["id"]==reach_id and record["status"]=="active":record["status"]="open"
            if self.cascade_enabled and result.get("model_tier")=="cheap":
                outcome,outcomes=self._classify_result(result)
                self._persist_cascade({"kind":"attempt-completed","task_id":result["task_id"],
                    "key":self._task_keys.pop(result["task_id"],""),"model":result.get("model"),
                    "model_tier":"cheap","model_attempt":result.get("model_attempt",1),
                    "outcome":outcome,"progress_outcomes":list(outcomes)[:8],
                    "reported_cost":result.get("reported_cost",0.0),"timestamp":time.time()})
                if outcome!="progress":
                    task=result.get("task_packet",{})
                    self._escalations.append({"worker_type":result.get("worker_type","coverage-reach"),
                        "area_id":result.get("area_id",""),"reach_record":task.get("reach_record"),
                        "summary":{"task_id":result["task_id"],"model":result.get("model"),
                            "status":result.get("status"),"give_up":bool(result.get("give_up")),
                            "progress_outcomes":list(outcomes)[:8],"error":str(result.get("error") or "")[-500:]}})
                    self._escalations[-1]["summary"]["model_summary"]=str(result.get("model_summary") or "")[-1000:]
                    self._persist_cascade({"kind":"escalation-queued","task_id":result["task_id"],
                        "reason":outcome,
                        "timestamp":time.time()})
            elif self.cascade_enabled:
                self._task_keys.pop(result["task_id"],None)
        if results:self.state.persist()
        if results:self._persist_cascade()
    def should_stop(self)->bool:
        # Never self-stop while budget remains: hidden CPV counts are unknown and the
        # evaluator ends the run itself once every CPV is found (R-26/R-57).
        return self.budget.expired()
