# Invalid Free

Source pattern: Check whether a pointer is borrowed, interior, stack-owned, or allocated by a different owner.

Controlled fields and boundary checks: Try paths that alter pointer origin; inspect allocation and free provenance.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
