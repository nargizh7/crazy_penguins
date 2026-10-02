# Integer Overflow To Undersized Allocation

Source pattern: Trace attacker-controlled factors through arithmetic into allocation and later copy sizes.

Controlled fields and boundary checks: Try operands near type maxima; compare computed allocation with actual write size.

Use GDB or a bounded symbolic check only to support a concrete hypothesis. A sanitizer crash location may be downstream of the cause. Candidate bytes require normal replay before submission.
