# Global Overflow

Source pattern: Trace indices and lengths into global arrays; distinguish static capacity from logical count.

Controlled fields and boundary checks: Try index/count boundaries and inspect the actual global object bound.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
