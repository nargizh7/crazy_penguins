# Signed/Unsigned Conversion

Source pattern: Trace negative or large values across casts, comparisons, and indexing.

Controlled fields and boundary checks: Try -1, 0, signed maximum, and signed maximum+1 when representable.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
