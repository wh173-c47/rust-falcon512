#!/usr/bin/env python3
"""Check bounds for the lazy NTT butterflies and subtractive Montgomery reduction.

The multiplication contract is 0 <= a < R, 0 <= b < Q. This covers all
lazy operands below 4Q and canonical multipliers. For p = a*b and
m = (p * Q^-1) mod R, the low halves of p and m*Q are identical. Therefore
hi(p) - hi(m*Q) = (p - m*Q)/R exactly. The correction below is mq_sub.
The storage checks are local butterfly bounds, not a proof of the whole NTT.
"""
from z3 import Solver, unsat

from pathlib import Path

with Path(__file__).with_suffix(".smt2").open() as source:
    solver = Solver()
    solver.from_string(source.read())
result = solver.check()
if result != unsat:
    raise RuntimeError(f"unproved bounds: {result}")
print("Subtractive REDC and local storage bounds proved.")
