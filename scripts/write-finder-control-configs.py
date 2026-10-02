#!/usr/bin/env python3
"""Prepare matched Finder controls; writes YAML only and never starts a run."""
from __future__ import annotations
import argparse
import copy
from pathlib import Path
import yaml

CONTROLS = {
    "legacy": {"CRS_ENTRYPOINT": "run_crs", "CRS_SUPERVISED_CONTROLLER": "false", "CRS_EVALUATION_CONTROL_LABEL":"LEGACY_CRS"},
    "supervised": {"CRS_ENTRYPOINT": "run_crs", "CRS_SUPERVISED_CONTROLLER": "true", "CRS_EVALUATION_CONTROL_LABEL":"SUPERVISED_CRS"},
    "fuzzer-only": {"CRS_ENTRYPOINT": "run_fuzzer_only", "CRS_SUPERVISED_CONTROLLER": "false", "CRS_FUZZER_ONLY_OFFLINE_CORPUS":"false", "CRS_EVALUATION_CONTROL_LABEL":"PLAIN_LIBFUZZER"},
    "fuzzer-offline-corpus": {"CRS_ENTRYPOINT": "run_fuzzer_only", "CRS_SUPERVISED_CONTROLLER": "false", "CRS_FUZZER_ONLY_OFFLINE_CORPUS":"true", "CRS_EVALUATION_CONTROL_LABEL":"LIBFUZZER_OFFLINE_CORPUS"},
}

def write_controls(source: Path, destination: Path, finder_name: str) -> list[Path]:
    if not source.is_file():
        raise ValueError(f"missing source config: {source}")
    config = yaml.safe_load(source.read_text())
    if not isinstance(config, dict) or not isinstance(config.get("experiment"), dict):
        raise ValueError("source config lacks experiment")
    compose = config.get("crs_compose", {})
    if finder_name not in compose or not isinstance(compose[finder_name], dict):
        raise ValueError(f"CRS not found in crs_compose: {finder_name}")
    destination.mkdir(parents=True, exist_ok=True)
    paths = []
    for label, overrides in CONTROLS.items():
        data = copy.deepcopy(config)
        data["experiment"]["name"] = f"{config['experiment']['name']}-{label}"
        entry = data["crs_compose"][finder_name]
        entry.setdefault("additional_env", {}).update(overrides)
        path = destination / f"finder-{label}.yaml"
        path.write_text(yaml.safe_dump(data, sort_keys=False))
        paths.append(path)
    return paths

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--finder-name", default="team-01-finder")
    args = parser.parse_args()
    for path in write_controls(args.input, args.out_dir, args.finder_name):
        print(path)

if __name__ == "__main__":
    main()
