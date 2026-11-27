"""Rates with 95% Wilson score intervals.

Why Wilson and not the normal approximation: with small n (e.g. 15 scenarios) and rates near
0 or 1, the normal interval can go below 0 or above 1 and is badly miscalibrated. Wilson stays
in [0, 1] and has good coverage at small n.
"""
from __future__ import annotations

import math


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float, float]:
    """Return (rate, low, high). For n == 0 returns NaNs."""
    if n == 0:
        return float("nan"), float("nan"), float("nan")
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return p, max(0.0, centre - half), min(1.0, centre + half)


def fmt_rate(k: int, n: int) -> str:
    p, lo, hi = wilson(k, n)
    if n == 0:
        return "n/a"
    return f"{100 * p:5.1f}% [{100 * lo:4.1f}, {100 * hi:5.1f}]"
