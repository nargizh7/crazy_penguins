# Upstream Provenance

## OSS-CRS Runtime

| Local path | Maintained fork | Branch | Pinned revision | Upstream baseline | License and attribution |
| --- | --- | --- | --- | --- | --- |
| `oss-crs/` | [Secure-Reasoning-Lab/oss-crs](https://github.com/Secure-Reasoning-Lab/oss-crs) | `CRC@CSAW` | `8eefe84d67b2339de920cef5794933d6befeefdb` | [ossf/oss-crs](https://github.com/ossf/oss-crs) at `39712ee41f9b198e13f756ba55c56c1bde163e85` | MIT; copyright OSS-CRS Contributors; author listed as Team Atlanta |

## CRS Components

This repository includes CRS components derived from the following Team Atlanta repositories.

| Component | Local path | Upstream repository | Upstream revision | License and attribution |
| --- | --- | --- | --- | --- |
| Claude Code Finder | `crs/crs-finder-claude-code/` | [Team-Atlanta/crs-bug-finding-template](https://github.com/Team-Atlanta/crs-bug-finding-template) | `9aaff24e79cb1a45dab3ab076ccf5b694f947dbb` plus repository-local enhancements | MIT declared in `pyproject.toml`; author listed as Team Atlanta |
| Claude Code Patcher | `crs/crs-patcher-claude-code/` | [Team-Atlanta/crs-claude-code](https://github.com/Team-Atlanta/crs-claude-code) | `42fb600e41cb71f38f488b1ac822de58d54cc1db` | MIT; copyright gts3.org (SSLab@Gatech); author listed as Team Atlanta |

The revisions above identify the source baselines used by this repository. Upstream authorship, license files, and copyright notices are retained with the corresponding components where provided.

The Claude Code Finder intentionally diverges from its baseline. Its retained
team changes add candidate replay and promotion, bounded workflows, native GDB
verification, additional fuzzing helpers, and regression tests. Codex Finder
and Patcher alternatives are intentionally not retained. The Claude Code
Patcher also intentionally diverges from its baseline with private candidate
isolation, deterministic build/PoV/test gates, immutable promotion, bounded
retries, and exactly-once submission.
