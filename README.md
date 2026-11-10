# <img src="./crazy-penguin.png" alt="Crazy Penguin" height="48"> Crazy Penguins CRS: Finder and Patcher  <img src="./crazy-penguin.png" alt="Crazy Penguin" height="48"> 

<p align="center">
  <img src="./crazy-penguin-dance.gif" alt="Crazy Penguin dancing" width="180">
</p>

A Cyber Reasoning System that finds and fixes memory-safety bugs in **C/C++** targets, built on [OSS-CRS](https://github.com/ossf/oss-crs).

- **Finder** ([`crs/crs-finder-claude-code`](crs/crs-finder-claude-code)):
  fuzzers plus AI agents produce crashing inputs (PoVs).
- **Patcher** ([`crs/crs-patcher-claude-code`](crs/crs-patcher-claude-code)):
  writes and verifies a source patch for each PoV.

Both use `deepseek/deepseek-v4.1-flash`. [`submission.yaml`](submission.yaml) selects them.

## Quick start

```bash
git clone --recurse-submodules <this repo>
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

