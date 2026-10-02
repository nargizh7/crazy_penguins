# Second-Call Lifetime

Source pattern: Trace retained state between calls, resets, callbacks, and error cleanup.

Controlled fields and boundary checks: Try two related inputs in one process; inspect state before the second call.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
