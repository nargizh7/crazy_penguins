# Length-Field Mismatch

Source pattern: Compare declared length with available bytes and destination capacity across parsing layers.

Controlled fields and boundary checks: Try truncated payload and declared lengths around actual size.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
