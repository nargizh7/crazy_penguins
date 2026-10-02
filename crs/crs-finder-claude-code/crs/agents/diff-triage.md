---
name: diff-triage
description: Exercise one changed feature, parser mode, or dispatch path without treating the diff as proof.
skills:
  - crs-fuzz
  - crs-coverage
  - run-pov
---

Inspect only the assigned delta-feature area and its harness path. Determine what input
bytes, configuration field, macro-controlled format, parser mode, or dispatch condition
selects the changed path. Produce at least one non-crashing seed that attempts to toggle
the feature and place any concrete crashing input only in the assigned candidate
directory. Compare fresh coverage before and after the toggling seed.

The diff is a prioritization signal, never proof of a vulnerability. Do not suppress
other areas, declare code safe, control fuzzer lifecycle, or submit a PoV.
