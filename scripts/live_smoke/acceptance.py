"""Acceptance aggregation for the canonical live smoke runner."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re
from typing import Iterable, Sequence

SEQUENCE_ASSERTIONS = frozenset({
    "exact_payloads",
    "actual_resumed_native_0rtt",
    "actual_resumed_random_0rtt",
    "local_ipv4_udp",
    "local_ipv6_udp",
    "routing_stats_accounting",
    "expected_negatives",
    "conditional_results_recorded",
})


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


def suite_items(names: Iterable[str], statuses: Iterable[str]) -> list[dict]:
    """Build aligned machine-readable suite results without splitting reasons."""
    names = tuple(names)
    statuses = tuple(statuses)
    if not names or len(names) != len(statuses):
        raise ValueError("suite names and statuses must be non-empty and aligned")
    return [
        {"suite": name, "status": status, "reason": None}
        for name, status in zip(names, statuses)
    ]


def aggregate_sequence(
    runs: Sequence[dict],
    required_suites: Iterable[str],
    expected_run_ids: Iterable[str] = ("CANONICAL-1", "CANONICAL-2", "CANONICAL-3"),
) -> Acceptance:
    """Accept only three complete, consecutive runs with identical provenance."""
    expected_run_ids = tuple(expected_run_ids)
    required_suites = tuple(required_suites)
    if not expected_run_ids or not required_suites or len(runs) != len(expected_run_ids):
        return Acceptance("NOT_READY", 1)
    if any(not isinstance(run, dict) for run in runs):
        return Acceptance("NOT_READY", 1)
    if tuple(run.get("run_id") for run in runs) != expected_run_ids:
        return Acceptance("NOT_READY", 1)

    identity_fields = ("sequence_id", "release_sha256", "client_sha256", "harness_manifest_sha256")
    identities = []
    artifact_dirs = []
    manifest_paths = []
    previous_finished_at = None
    for run in runs:
        index = len(identities) + 1
        if run.get("status") == "FAIL":
            return Acceptance("FAILED", 1)
        if run.get("status") != "READY" or run.get("complete") is not True:
            return Acceptance("NOT_READY", 1)
        if run.get("top_level_exit_status") != 0 or run.get("validator_exit_status") != 0:
            return Acceptance("NOT_READY", 1)
        if run.get("cleanup_status") != "PASS" or run.get("artifact_manifest_verified") is not True:
            return Acceptance("NOT_READY", 1)
        if run.get("pre_start_resources_clean") is not True:
            return Acceptance("NOT_READY", 1)
        if run.get("attempt_index") != index:
            return Acceptance("NOT_READY", 1)
        expected_predecessor = None if index == 1 else expected_run_ids[index - 2]
        if run.get("previous_accepted_run_id") != expected_predecessor:
            return Acceptance("NOT_READY", 1)
        if run.get("intervening_canonical_attempts") != []:
            return Acceptance("NOT_READY", 1)
        started_at = run.get("started_at")
        finished_at = run.get("finished_at")
        try:
            started = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
            finished = datetime.fromisoformat(finished_at.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError):
            return Acceptance("NOT_READY", 1)
        if started.tzinfo is None or finished.tzinfo is None:
            return Acceptance("NOT_READY", 1)
        if finished <= started or (previous_finished_at is not None and started < previous_finished_at):
            return Acceptance("NOT_READY", 1)
        previous_finished_at = finished
        if tuple(run.get("mandatory_suites", ())) != required_suites:
            return Acceptance("NOT_READY", 1)
        suite_results = run.get("suite_results", {})
        if set(suite_results) != set(required_suites):
            return Acceptance("NOT_READY", 1)
        if any(suite_results[name] != "PASS" for name in required_suites):
            return Acceptance("FAILED", 1)
        assertions = run.get("required_assertions", {})
        if set(assertions) != SEQUENCE_ASSERTIONS or any(value is not True for value in assertions.values()):
            return Acceptance("NOT_READY", 1)
        artifact_dir = run.get("artifact_dir")
        frozen_manifest_path = run.get("frozen_manifest_path")
        artifact_manifest_path = run.get("artifact_manifest_path")
        artifact_manifest_sha256 = run.get("artifact_manifest_sha256")
        if any(not isinstance(value, str) or not value.startswith("/")
               for value in (artifact_dir, frozen_manifest_path, artifact_manifest_path)):
            return Acceptance("NOT_READY", 1)
        if not isinstance(artifact_manifest_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", artifact_manifest_sha256):
            return Acceptance("NOT_READY", 1)
        artifact_dirs.append(artifact_dir)
        manifest_paths.append(frozen_manifest_path)
        identity = tuple(run.get(field) for field in identity_fields)
        if any(not isinstance(value, str) or not value for value in identity):
            return Acceptance("NOT_READY", 1)
        identities.append(identity)

    if len(set(identities)) != 1:
        return Acceptance("NOT_READY", 1)
    if len(set(artifact_dirs)) != len(expected_run_ids) or len(set(manifest_paths)) != 1:
        return Acceptance("NOT_READY", 1)
    return Acceptance("READY", 0)
