# Overlapping Copy

Source pattern: Check whether source and destination regions can overlap and whether copy length is controlled.

Controlled fields and boundary checks: Try shifts around zero and object length; inspect both pointer ranges.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
