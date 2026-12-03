#!/usr/bin/env python3
"""Synthetic plurality ballot-polling audit through SHANGRLA's ALPHA martingale.

The paper list is candidate indexes, or -1 for an undervote. It is not a
secret ballot and not a cast-vote record. softwareIndependent stays false.
The numpy seed is a lab draw, not a public ceremony. Arlo is not invoked.
SHANGRLA is AGPL-3.0 and is imported from the verifier environment. Its
source is not vendored in this repository.
"""

import json
import sys

import numpy as np
from shangrla.core.NonnegMean import NonnegMean


def main() -> int:
    spec = json.load(sys.stdin)
    method = spec.get("method", "plurality")
    if method != "plurality":
        json.dump({"error": "refused: only plurality paper indexes", "softwareIndependent": False}, sys.stdout)
        sys.stdout.write("\n")
        return 2
    winner = int(spec["reportedWinner"])
    loser = int(spec["reportedLoser"])
    paper = [int(value) for value in spec["paper"]]
    alpha = float(spec.get("alpha", 0.05))
    seed = int(spec.get("seed", 20261202))
    if not paper:
        json.dump({"error": "empty paper", "softwareIndependent": False}, sys.stdout)
        sys.stdout.write("\n")
        return 2
    values = []
    for index in paper:
        if index == winner:
            values.append(1.0)
        elif index == loser:
            values.append(0.0)
        else:
            values.append(0.5)
    order = np.random.Generator(np.random.PCG64(seed)).permutation(len(values))
    sample = np.array([values[int(i)] for i in order], dtype=float)
    audit = NonnegMean(N=len(sample), t=0.5, u=1.0, random_order=True)
    p_value, _history = audit.alpha_mart(sample)
    p_value = float(p_value)
    confirmed = bool(p_value <= alpha)
    json.dump(
        {
            "tool": "shangrla",
            "test": "alpha_mart",
            "population": len(sample),
            "alpha": alpha,
            "seed": seed,
            "pValue": p_value,
            "confirmed": confirmed,
            "escalated": not confirmed,
            "softwareIndependent": False,
            "comparisonAudit": False,
            "note": "Fixed numpy seed. Not a public random sample. Not Arlo. Not a binding audit.",
        },
        sys.stdout,
    )
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
