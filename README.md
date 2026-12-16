# <img src="./crazy-penguin.png" alt="Crazy Penguin" height="48"> Crazy Penguins CRS: Finder and Patcher  <img src="./crazy-penguin.png" alt="Crazy Penguin" height="48">

<p align="center">
  <img src="./crazy-penguin-dance.gif" alt="Crazy Penguin dancing" width="180">
</p>

A Cyber Reasoning System that finds and fixes memory-safety bugs in **C/C++** targets (the Patcher also accepts JVM targets), built on [OSS-CRS](https://github.com/ossf/oss-crs).

- **Finder** ([`crs/crs-finder-claude-code`](crs/crs-finder-claude-code)):
  fuzzers plus AI agents produce crashing inputs (PoVs).
- **Patcher** ([`crs/crs-patcher-claude-code`](crs/crs-patcher-claude-code)):
  writes and verifies a source patch for each PoV.

The Finder and Patcher use only `deepseek/deepseek-v4.1-flash`, as set in
[`configs/finder-claude-code.yaml`](configs/finder-claude-code.yaml) and
[`configs/patcher-claude-code.yaml`](configs/patcher-claude-code.yaml).
GLM routes remain in [`configs/litellm-config.yaml`](configs/litellm-config.yaml) but are not selected.
[`submission.yaml`](submission.yaml) selects both components.

You are viewing the **`final`** branch.

## Branches and repositories

| Where | What it is |
| --- | --- |
| [`main`](https://github.com/nargizh7/crazy_penguins/tree/main) | Default branch; same code as `qualification`. |
| [`final`](https://github.com/nargizh7/crazy_penguins/tree/final) | Final-round submission. Run steps: [`docs/RUNBOOK.md`](https://github.com/nargizh7/crazy_penguins/blob/final/docs/RUNBOOK.md). |
| [`qualification`](https://github.com/nargizh7/crazy_penguins/tree/qualification) | Qualification-round submission. Run steps: [`docs/RUNBOOK.md`](https://github.com/nargizh7/crazy_penguins/blob/qualification/docs/RUNBOOK.md). |
| [crs-crazy-penguins-finder](https://github.com/nargizh7/crs-crazy-penguins-finder) | Standalone Finder, registered with OSS-CRS. |
| [crs-crazy-penguins-patcher](https://github.com/nargizh7/crs-crazy-penguins-patcher) | Standalone Patcher, registered with OSS-CRS. |
| [ossf/oss-crs#549](https://github.com/ossf/oss-crs/pull/549) | Pull request adding both to the OSS-CRS registry. |

## Quick start

```bash
git clone --recurse-submodules https://github.com/nargizh7/crazy_penguins.git
cd crazy_penguins
./scripts/setup.sh
uv run --project ../CRC-Evaluate crsbench submission validate .
```

Needs Linux, Docker Compose v2, [uv](https://docs.astral.sh/uv/) and
[CRC-Evaluate](https://github.com/Secure-Reasoning-Lab/CRC-Evaluate) cloned beside this repo.

## Layout

```
crs/          Finder and Patcher
configs/      local run profiles
scripts/      setup and run helpers
submissions/  run results
```
