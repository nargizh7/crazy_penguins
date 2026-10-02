"""CLI for staging and inspecting bounded generator programs."""
from __future__ import annotations
import argparse,os,shutil
from pathlib import Path
def main(argv=None):
 p=argparse.ArgumentParser(prog="crs-gen");p.add_argument("script",type=Path,nargs="?");p.add_argument("--work-dir",type=Path,default=Path("/work/agent/generators/pending"));a=p.parse_args(argv);a.work_dir.mkdir(parents=True,exist_ok=True)
 if a.script:
  target=a.work_dir/a.script.name;partial=target.with_name(target.name+".partial");shutil.copy2(a.script,partial);os.replace(partial,target);marker=target.parent/f"{target.name}.done";marker_partial=marker.with_name(marker.name+".partial");marker_partial.touch();os.replace(marker_partial,marker);print(target)
 else:print("\n".join(str(x) for x in sorted(a.work_dir.glob("*.done"))))
 return 0
if __name__=="__main__":raise SystemExit(main())
