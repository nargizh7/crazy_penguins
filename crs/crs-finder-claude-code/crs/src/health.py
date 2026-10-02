"""Periodic health evidence, resource pressure, and component error registry."""
from __future__ import annotations
import json
import os
import shutil
import time
from pathlib import Path
from crs.src.limits import env_int
from crs.src.schemas import atomic_write_json,validate_record
class HealthMonitor:
    def __init__(self,root:Path,fuzzers,workers=None,*,state=None,router=None,cost_ledger=None,promoter=None,coverage=None):
        self.root=root;self.fuzzers=fuzzers;self.workers=workers;self.state=state
        self.router=router;self.cost_ledger=cost_ledger;self.promoter=promoter;self.coverage=coverage
        self.errors={};self.last=0.0;self.root.mkdir(parents=True,exist_ok=True)
        self.minimum_free_disk=env_int("CRS_MIN_FREE_DISK_GB",5,1,100)*1024**3
    def record_error(self,name:str,exc:BaseException)->None:self.errors[name]=str(exc)
    def disk_pressure(self)->bool:
        return shutil.disk_usage(self.root).free<self.minimum_free_disk
    def model_work_allowed(self)->bool:
        router_ok=self.router is None or self.router.can_start()
        cost_ok=self.cost_ledger is None or self.cost_ledger.can_start()
        return router_ok and cost_ok
    def _replay_queue(self)->int:
        if self.promoter is None or not hasattr(self.promoter,"raw_backlog"):return 0
        try:return int(self.promoter.raw_backlog())
        except BaseException as exc:
            self.record_error("replay.backlog",exc);return 0
    def write_record(self,force:bool=False)->dict:
        now=time.monotonic()
        if not force and now-self.last<60:return {}
        disk=shutil.disk_usage(self.root)
        try:pages=os.sysconf("SC_AVPHYS_PAGES");size=os.sysconf("SC_PAGE_SIZE")
        except (AttributeError,ValueError,OSError):pages,size=0,0  # not exposed on macOS
        latest=getattr(self.coverage,"latest",{}) or {}
        record={"timestamp":time.time(),"free_disk":disk.free,"free_ram":pages*size,
            "crs_disk_used":disk.used,"disk_pressure":disk.free<self.minimum_free_disk,
            "fuzzers":self.fuzzers.snapshot(),"replay_queue":self._replay_queue(),
            "active_workers":self.workers.active_count() if self.workers else 0,
            "worker_capacity":dict(getattr(self.workers,"last_capacity",{}) or {}),
            "model_health":dict(getattr(self.router,"health",{}) or {}),
            "model_work_allowed":self.model_work_allowed(),
            "cost_used":float(getattr(self.cost_ledger,"spent",0.0)),
            "cost_ceiling":float(getattr(self.cost_ledger,"ceiling",0.0)),
            "last_coverage_increase_seconds":float(latest.get("last_growth_seconds_ago",0.0)),
            "open_areas":len(self.state.open_areas()) if self.state else 0,
            "found_families":list(getattr(self.state,"found_families",[]) or []),
            "component_errors":dict(self.errors)}
        record=validate_record("HealthRecord",record)
        atomic_write_json(self.root/"health-latest.json",record,schema="HealthRecord")
        with (self.root/"health.jsonl").open("a") as stream:
            stream.write(json.dumps(record,sort_keys=True)+"\n")
        self.last=now
        return record
