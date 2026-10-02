# Stack Overflow

Source pattern: Trace input length into fixed local arrays and copies; check truncation and terminators.

Controlled fields and boundary checks: Try array boundary sizes; inspect the local buffer size and first invalid write.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
