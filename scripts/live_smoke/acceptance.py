"""Acceptance aggregation for the canonical live smoke runner."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class Acceptance:
    status: str
    exit_code: int


def aggregate(required: Iterable[str], results: dict[str, str]) -> Acceptance:
    required = tuple(required)
    if not required:
        return Acceptance("NOT_READY", 1)
    if any(name not in results for name in required):
        return Acceptance("NOT_READY", 1)
    statuses = [results[name] for name in required]
    if any(status == "FAIL" for status in statuses):
        return Acceptance("FAILED", 1)
    if any(status in ("SKIP_ENVIRONMENT", "NOT_RUN") for status in statuses):
        return Acceptance("NOT_READY", 1)
    if all(status == "PASS" for status in statuses):
        return Acceptance("READY", 0)
    # Unsupported is only valid for optional cases and never satisfies a gate.
    return Acceptance("NOT_READY", 1)
