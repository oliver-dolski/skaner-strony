"""Ocena 0-100 i litera A-F z ustaleń."""

from .model import HIGH, LOW, MEDIUM

WEIGHTS = {HIGH: 15, MEDIUM: 7, LOW: 3}


def score(findings):
    points = max(0, 100 - sum(WEIGHTS.get(f.severity, 0) for f in findings))
    for limit, grade in ((90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if points >= limit:
            return points, grade
    return points, "F"
