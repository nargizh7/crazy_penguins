# Double Free

Source pattern: Trace ownership changes and cleanup paths that can free the same pointer twice.

Controlled fields and boundary checks: Try error and success transitions; inspect both free call sites.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
