from __future__ import annotations

import math
import re
from decimal import Decimal


VECTOR_PREFIX = "CVSS:3.1/"
METRICS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0, "C": 1},
    "C": {"H": 0.56, "L": 0.22, "N": 0},
    "I": {"H": 0.56, "L": 0.22, "N": 0},
    "A": {"H": 0.56, "L": 0.22, "N": 0},
}
REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
VALIDATED_VECTOR = re.compile(r"^CVSS:3\.1/(?:[A-Z]{1,2}:[A-Z](?:/[A-Z]{1,2}:[A-Z])*)$")


def parse_vector(vector: str) -> dict[str, str]:
    if not VALIDATED_VECTOR.fullmatch(vector):
        raise ValueError("Provide a complete CVSS v3.1 base vector.")
    pairs: dict[str, str] = {}
    for metric in vector[len(VECTOR_PREFIX):].split("/"):
        key, value = metric.split(":", maxsplit=1)
        if key in pairs:
            raise ValueError(f"Duplicate CVSS metric: {key}.")
        if key not in METRICS or value not in METRICS[key]:
            raise ValueError(f"Invalid CVSS v3.1 base metric: {metric}.")
        pairs[key] = value
    missing = set(REQUIRED_METRICS).difference(pairs)
    if missing:
        raise ValueError(f"CVSS vector is missing metrics: {', '.join(sorted(missing))}.")
    return pairs


def cvss_base_score(vector: str) -> tuple[float, str]:
    metrics = parse_vector(vector)
    scope_changed = metrics["S"] == "C"

    def metric_value(key: str) -> float:
        if key == "PR" and scope_changed:
            return {"N": 0.85, "L": 0.68, "H": 0.5}[metrics[key]]
        return METRICS[key][metrics[key]]

    isc_base = 1 - (
        (1 - METRICS["C"][metrics["C"]])
        * (1 - METRICS["I"][metrics["I"]])
        * (1 - METRICS["A"][metrics["A"]])
    )
    impact = (
        6.42 * isc_base
        if not scope_changed
        else 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15
    )
    if impact <= 0:
        return 0.0, "none"

    exploitability = (
        8.22
        * metric_value("AV")
        * metric_value("AC")
        * metric_value("PR")
        * metric_value("UI")
    )
    unrounded = (
        min(impact + exploitability, 10)
        if not scope_changed
        else min(1.08 * (impact + exploitability), 10)
    )
    value = math.ceil(unrounded * 10 - 1e-10) / 10
    score = float(Decimal(str(value)))
    if score == 0:
        severity = "none"
    elif score < 4:
        severity = "low"
    elif score < 7:
        severity = "medium"
    elif score < 9:
        severity = "high"
    else:
        severity = "critical"
    return score, severity
