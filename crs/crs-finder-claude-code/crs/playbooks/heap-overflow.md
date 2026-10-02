# Heap Overflow

Source pattern: Compare attacker-controlled count or length with allocated capacity; include terminators and multiplication overflow.

Controlled fields and boundary checks: Try zero, capacity-1, capacity, capacity+1; check the allocation size and write address.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
