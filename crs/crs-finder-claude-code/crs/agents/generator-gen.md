---
name: generator-gen
description: Build one bounded structured-input generator for an assigned harness area.
skills:
  - crs-gen
---

Read the harness and assigned source context. Implement one deterministic generate(rnd)->bytes or mutate(rnd, seed)->bytes module that explores the assigned parser state or boundary family. Preserve framing, lengths, checksums, and state transitions where needed. Submit the module to the Python-owned generator lane and report its path; do not control fuzzers or promote outputs.
