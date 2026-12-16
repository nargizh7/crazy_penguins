# Crazy Penguins CRS: Finder and Patcher

This repository is a Cyber Reasoning System (CRS) that finds and fixes memory
bugs in C/C++ and JVM targets. The **Finder** discovers crashing inputs (PoVs)
in a target, and the **Patcher** generates source patches that fix them.

The Finder and Patcher are built on the **Claude Code CLI**, which is used only
as the agent runtime (it plans, reads source, edits files, and runs tools). The
current `final` configuration routes both components to **DeepSeek V4.1 Flash**
through the evaluator's LiteLLM proxy; GLM routes remain available in the
LiteLLM config but are not selected by the active agent lanes.
[CRC-Evaluate](https://github.com/Secure-Reasoning-Lab/CRC-Evaluate) is the separate harness that builds a benchmark target, runs the two stages,
scores PoVs into CPVs, and independently verifies each patch.

## Planned final-round VM run

We plan to run the `final` branch on the Google Compute Engine VM
`crazy-penguins-final-round` in project `aixcc-crs-2026-513318`, zone
`us-east4-a`. It is an `n4-custom-12-98304` instance with **12 vCPUs and 96 GB
configured RAM** (94 GiB visible in the guest), running Ubuntu 22.04. Its
500 GB Hyperdisk Balanced boot disk is provisioned for 9,000 IOPS and 480 MiB/s
throughput; the guest sees a 485 GiB root filesystem. Docker with Compose and
the `uv` Python tool are installed. These are the VM's resources, not an
organizer specification or a measured result for this branch.

The plan is to register this repository's Finder and Patcher with the separate
CRC-Evaluate qualification harness, then do a small end-to-end smoke test before
running the final-round queue. Each queue row must specify its benchmark,
`delta` or `full` mode, harness, and sanitizer; in particular, do not let a
missing sanitizer column silently select the evaluator default. The Finder
runs first, and the Patcher consumes its validated PoVs. Keep runs in a named
evaluator `.run/` directory so logs and results from separate attempts stay
separate. Run benchmarks sequentially on this 12-vCPU VM, monitor free disk
space, and review the evaluator's PoV and patch verdicts rather than treating
an agent's own report as a score. The final-round benchmark list and outcomes
are not claimed here until they are actually run.

The repository's run profiles may request up to 16 cores and 64 GB. On this
VM, use a 12-core, 64 GB evaluator resource allocation (for example,
`CORES=12 MEMORY=64G` with the evaluator queue runner) and check generated
configs before launching. The VM has no swap, so avoid concurrent benchmark
builds that compete for memory and disk.

## How it fits together

There are three separate pieces, and knowing which is which makes the commands
below clear.

1. **This repository** holds the CRS itself: the agent code in [`crs/`](../crs/),
   the run profiles in [`configs/`](../configs/) that choose the models and budgets,
   and the driver scripts in [`scripts/`](../scripts/).
2. [`oss-crs/`](../oss-crs/) is the execution engine, included as a Git submodule. A
   submodule is a second repository referenced from this one at a single, fixed
   revision. Here it is locked to commit `8eefe84` of the
   [Secure-Reasoning-Lab OSS-CRS fork](https://github.com/Secure-Reasoning-Lab/oss-crs),
   which is the exact engine revision this CRS was built and tested against.
   Locking it means every clone builds against identical engine code, so a later
   change upstream cannot silently alter how a run behaves. A plain `git clone`
   does not download submodule contents, so the folder is empty until you run the
   fetch command in Step 0.
3. [CRC-Evaluate](https://github.com/Secure-Reasoning-Lab/CRC-Evaluate) is the
   benchmark harness. It is a separate project that lives outside this repository,
   and you point each run at a local copy of it.

## Repository layout

Every path below is a link, with a short note on what it is for.

Top level:

- [`submission.yaml`](../submission.yaml) names the Finder and Patcher that form the submission.
- [`configs/`](../configs/) holds the run profiles the driver reads:
  [`litellm-config.yaml`](../configs/litellm-config.yaml) defines the model routes
  (DeepSeek is selected by the current agent profiles), and
  [`finder-claude-code.yaml`](../configs/finder-claude-code.yaml) and
  [`patcher-claude-code.yaml`](../configs/patcher-claude-code.yaml) set the per-stage
  models, budgets, and environment.
- [`scripts/`](../scripts/) holds the driver and its helpers, listed below.
- [`crs/`](../crs/) holds the two CRS components, listed below.
- [`oss-crs/`](../oss-crs/) is the pinned OSS-CRS engine submodule.
- [`.env.example`](../.env.example) is the template for your local, uncommitted `.env`.

Inside [`scripts/`](../scripts/):

- [`run-benchmark-campaign.sh`](../scripts/run-benchmark-campaign.sh) is the main
  driver that builds the target and runs the Finder, validation, Patcher, and verification.
- [`run-finder.sh`](../scripts/run-finder.sh) and [`run-patcher.sh`](../scripts/run-patcher.sh)
  run a single stage directly against OSS-CRS (this is the Patcher-only path),
  through [`run-e2e.sh`](../scripts/run-e2e.sh) and [`run-claude-e2e.sh`](../scripts/run-claude-e2e.sh).
- [`check-llm-endpoint.py`](../scripts/check-llm-endpoint.py) confirms your keys reach each configured model.
- [`collect-crsbench-evidence.sh`](../scripts/collect-crsbench-evidence.sh) copies a finished run's evidence into [`submissions/`](../submissions/).
- [`load-local-env.sh`](../scripts/load-local-env.sh) loads allowlisted values from `.env` without executing the file.
- [`archive-failed-trials.sh`](../scripts/archive-failed-trials.sh) moves an earlier trial aside so a rerun cannot reuse it.
- [`setup.sh`](../scripts/setup.sh) and [`clean.sh`](../scripts/clean.sh) initialise the submodule and check prerequisites, and clean generated state.

Inside [`crs/crs-finder-claude-code/`](../crs/crs-finder-claude-code/), the Finder:

- [`oss-crs/crs.yaml`](../crs/crs-finder-claude-code/oss-crs/crs.yaml) is the component manifest (type, required models, resources) that the evaluator reads.
- [`crs/src/`](../crs/crs-finder-claude-code/crs/src) is the Python engine: per-task model routing, the agent driver, and the fuzzing supervisor.
- [`crs/entrypoint/`](../crs/crs-finder-claude-code/crs/entrypoint) holds the container entrypoints, of which `run_crs.py` is the default.
- [`crs/agents/`](../crs/crs-finder-claude-code/crs/agents) and [`crs/playbooks/`](../crs/crs-finder-claude-code/crs/playbooks) hold the agent prompts and the per-bug-class strategies.
- [`builder/`](../crs/crs-finder-claude-code/builder) compiles the target under AFL, coverage, debug, and CodeQL, and [`corpora/`](../crs/crs-finder-claude-code/corpora) holds seed inputs.

Inside [`crs/crs-patcher-claude-code/`](../crs/crs-patcher-claude-code/), the Patcher:

- [`oss-crs/crs.yaml`](../crs/crs-patcher-claude-code/oss-crs/crs.yaml) is the component manifest, and [`oss-crs/`](../crs/crs-patcher-claude-code/oss-crs) also holds the build Dockerfiles.
- [`patcher.py`](../crs/crs-patcher-claude-code/patcher.py) is the entrypoint.
- [`patcher_core/`](../crs/crs-patcher-claude-code/patcher_core) is the engine:
  `runtime.py` is the attempt loop, `health.py` is the model canary,
  `verifier.py` runs the build, PoV, and test gates, and `repair_context.py`,
  `candidates.py`, `promotion.py`, and `policy.py` support them.
- [`agents/`](../crs/crs-patcher-claude-code/agents) holds the patch-agent prompt and its prompt sections.

## Credentials

All secrets live in a local file named `.env` at the repository root. This file
is listed in [`.gitignore`](../.gitignore) and is never committed, because it holds
live API keys: committing it would publish those keys to anyone who can read the
repository. Create it from [`.env.example`](../.env.example) and fill in four
values, which are two provider pairs. In each pair the base URL is the address
requests are sent to, and the key is the secret that authenticates them.

| Variable                    | What it is
| --------------------------- | ------------------------------------------------------------ |
| `DEEPSEEK_API_BASE_URL`     | the DeepSeek Messages API, `https://api.deepseek.com/anthropic` |
| `DEEPSEEK_API_KEY`          | key for the selected DeepSeek model route                     |
| `LITELLM_UPSTREAM_BASE_URL` | upstream model gateway address                                |
| `LITELLM_UPSTREAM_API_KEY`  | key for optional upstream model routes                        |


## Step 0: configure before your first run

Everything in this step must be in place before a run starts, because the
campaign checks each item and aborts early if one is missing, rather than failing
hours into a build.

```bash
cd crazy_penguins

# Download the pinned oss-crs engine. Without this the engine folder is empty and
# no build can run.
git submodule update --init --recursive

# Create the secrets file, then open it and fill in the four values above.
# chmod 600 keeps it readable only by you.
cp -n .env.example .env && chmod 600 .env
"${EDITOR:-nano}" .env

# Give the run a CRC-Evaluate harness. Reusing one that already sits next to this
# repo avoids re-downloading benchmark targets.
ln -s ../CRC-Evaluate CRC-Evaluate
```

You also need, for the same reason the campaign checks them: Docker running (it
builds targets in containers), [uv](https://docs.astral.sh/uv/) installed (it
runs CRC-Evaluate), Tailscale connected if an upstream gateway requires the
organizer network, and Hugging Face access to the gated CRSBench dataset
(the targets are downloaded from it).

Confirm the setup is sound before spending money on a run:

```bash
# Docker must be running, or builds cannot start.
docker info >/dev/null 2>&1 && echo "Docker is running"

# Confirms this repo is a valid submission (the two CRS components resolve).
uv run --project CRC-Evaluate crsbench submission validate .

# Confirms your keys actually reach each configured model, so a run does not fail
# on the first model call.
uv run --project CRC-Evaluate python scripts/check-llm-endpoint.py configs/litellm-config.yaml
```

## Running a benchmark

All runs go through [`scripts/run-benchmark-campaign.sh`](../scripts/run-benchmark-campaign.sh).
Two things about it matter in this repository:

1. It runs the Finder first and then the Patcher in the same invocation. There is
   no Patcher-only mode, so a full run always starts with the Finder.
2. By default it commits and pushes the collected evidence to this repository.
   You decide when to share results, so pass `--no-push` to keep every result
   local and make no Git commit or push.

The flags you will use:

- `--mode delta|full` chooses the benchmark variant, and must match the target
  (`*-full-*` targets use `full`, everything else uses `delta`).
- `--skip-patcher` runs the Finder and stops, which is faster when you only want
  to see whether bugs are found.
- `--no-push` keeps every result local and makes no Git commit or push.

### Step 1: run the Finder only

```bash
./scripts/run-benchmark-campaign.sh --benchmark afc-mongoose-delta-01 --mode delta --skip-patcher --no-push
```

This builds the target, runs the Finder, validates its PoVs into CPVs, and writes
everything under `logs/`. It does not run the Patcher and does not push anything.

### Step 2: review the Finder result

```bash
cat logs/campaign-afc-mongoose-delta-01-*/campaign-summary.md
tail -f logs/campaign-afc-mongoose-delta-01-*/finder-run.log   # live, while it runs
```

The summary lists the validated CPVs. If the Finder found none, there is nothing
for the Patcher to fix and you can stop here.

### Step 3: save or push the Finder evidence (optional)

Pushing is a deliberate choice, not automatic. When you want a run's evidence in
the repository, collect it and commit it yourself:

```bash
./scripts/collect-crsbench-evidence.sh --evaluator-dir CRC-Evaluate \
  --benchmark afc-mongoose-delta-01 \
  --experiment team-01-finder-afc-mongoose-delta-01 --stage finder
git add submissions/crsbench/afc-mongoose-delta-01 && git commit -m "finder evidence: afc-mongoose-delta-01" && git push
```

### Step 4: run the Patcher

The Patcher needs the Finder's validated CPVs, so run the full campaign without
`--skip-patcher`:

```bash
./scripts/run-benchmark-campaign.sh --benchmark afc-mongoose-delta-01 --mode delta --no-push
```

This runs the Finder, hands its CPVs to the Patcher, generates patches, and
verifies each one against the build, the PoV, and the test suite. Because the
driver has no Patcher-only mode, this repeats the Finder stage first.

### Step 5: review and save the Patcher evidence

Review `campaign-summary.md` as in Step 2 (it now also carries the Patcher
verdict), then collect and push its evidence the same way as Step 3, using
`--experiment team-01-patcher-afc-mongoose-delta-01 --stage patcher`.

## Attribution

The upstream OSS-CRS runtime and the integrated CRS components keep their own
licenses. Their source repositories and pinned revisions are listed in
[`docs/UPSTREAM-PROVENANCE.md`](../docs/UPSTREAM-PROVENANCE.md).
