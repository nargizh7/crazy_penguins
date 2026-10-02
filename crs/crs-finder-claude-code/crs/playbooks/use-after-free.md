# Use After Free

Source pattern: Trace allocation, release, and later use across callbacks or repeated calls.

Controlled fields and boundary checks: Try two-step inputs and inspect object lifetime at free and dereference.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
