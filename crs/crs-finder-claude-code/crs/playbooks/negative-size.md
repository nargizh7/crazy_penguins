# Negative Size

Source pattern: Trace signed parsed lengths through conversion to size_t or pointer arithmetic.

Controlled fields and boundary checks: Try negative one and minimum signed value; inspect converted size.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
