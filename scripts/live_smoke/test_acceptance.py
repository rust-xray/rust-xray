import unittest

from acceptance import aggregate, aggregate_sequence, suite_items


def accepted_run(run_id):
    index = int(run_id.rsplit("-", 1)[1])
    suites = (
        "reality",
        "udp",
        "vless-encryption",
        "vless-encryption-0rtt",
        "vless-encryption-0rtt-random",
        "xhttp",
    )
    return {
        "run_id": run_id,
        "attempt_index": index,
        "previous_accepted_run_id": None if index == 1 else f"CANONICAL-{index - 1}",
        "intervening_canonical_attempts": [],
        "sequence_id": "VLESS-4F.6-CANONICAL-SERIES-2",
        "status": "READY",
        "complete": True,
        "top_level_exit_status": 0,
        "validator_exit_status": 0,
        "cleanup_status": "PASS",
        "pre_start_resources_clean": True,
        "artifact_manifest_verified": True,
        "artifact_dir": f"/evidence/CANONICAL-{index}",
        "frozen_manifest_path": "/evidence/frozen-manifest.json",
        "artifact_manifest_path": f"/evidence/CANONICAL-{index}/checksums.sha256",
        "artifact_manifest_sha256": f"{index:064x}",
        "started_at": f"2026-12-14T20:0{index}:00Z",
        "finished_at": f"2026-12-14T20:0{index}:30Z",
        "mandatory_suites": suites,
        "suite_results": {name: "PASS" for name in suites},
        "required_assertions": {
            "exact_payloads": True,
            "actual_resumed_native_0rtt": True,
            "actual_resumed_random_0rtt": True,
            "local_ipv4_udp": True,
            "local_ipv6_udp": True,
            "routing_stats_accounting": True,
            "expected_negatives": True,
            "conditional_results_recorded": True,
        },
        "release_sha256": "release",
        "client_sha256": "client",
        "harness_manifest_sha256": "manifest",
    }


class AcceptanceTests(unittest.TestCase):
    def test_pass_only_mandatory_results_are_ready(self):
        result = aggregate(["tcp", "udp"], {"tcp": "PASS", "udp": "PASS"})
        self.assertEqual((result.status, result.exit_code), ("READY", 0))

    def test_mandatory_failure_fails(self):
        result = aggregate(["tcp"], {"tcp": "FAIL"})
        self.assertEqual((result.status, result.exit_code), ("FAILED", 1))

    def test_mandatory_environment_skip_is_not_ready(self):
        result = aggregate(["tcp"], {"tcp": "SKIP_ENVIRONMENT"})
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))

    def test_missing_mandatory_result_is_not_ready(self):
        result = aggregate(["tcp", "udp"], {"tcp": "PASS"})
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))

    def test_optional_unsupported_does_not_satisfy_mandatory_gate(self):
        result = aggregate(["tcp"], {"optional-feature": "UNSUPPORTED"})
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))

    def test_empty_selection_is_not_ready(self):
        result = aggregate([], {})
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))

    def test_three_complete_matching_runs_are_ready(self):
        runs = [accepted_run(f"CANONICAL-{index}") for index in range(1, 4)]
        result = aggregate_sequence(runs, runs[0]["mandatory_suites"])
        self.assertEqual((result.status, result.exit_code), ("READY", 0))

    def test_missing_or_incomplete_run_is_not_ready(self):
        runs = [accepted_run(f"CANONICAL-{index}") for index in range(1, 3)]
        result = aggregate_sequence(runs, runs[0]["mandatory_suites"])
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))
        runs.append(accepted_run("CANONICAL-3"))
        runs[-1]["complete"] = False
        result = aggregate_sequence(runs, runs[0]["mandatory_suites"])
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))

    def test_rejected_run_cannot_complete_sequence(self):
        runs = [accepted_run(f"CANONICAL-{index}") for index in range(1, 4)]
        runs[1]["suite_results"]["xhttp"] = "FAIL"
        result = aggregate_sequence(runs, runs[0]["mandatory_suites"])
        self.assertEqual((result.status, result.exit_code), ("FAILED", 1))

    def test_mixed_artifact_identity_is_not_ready(self):
        runs = [accepted_run(f"CANONICAL-{index}") for index in range(1, 4)]
        runs[2]["client_sha256"] = "different-client"
        result = aggregate_sequence(runs, runs[0]["mandatory_suites"])
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))

    def test_missing_canonical_assertion_is_not_ready(self):
        runs = [accepted_run(f"CANONICAL-{index}") for index in range(1, 4)]
        del runs[1]["required_assertions"]["actual_resumed_random_0rtt"]
        result = aggregate_sequence(runs, runs[0]["mandatory_suites"])
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))

    def test_mixed_sequence_identity_is_not_ready(self):
        runs = [accepted_run(f"CANONICAL-{index}") for index in range(1, 4)]
        runs[2]["sequence_id"] = "different-sequence"
        result = aggregate_sequence(runs, runs[0]["mandatory_suites"])
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))

    def test_intervening_attempt_or_wrong_predecessor_is_not_ready(self):
        runs = [accepted_run(f"CANONICAL-{index}") for index in range(1, 4)]
        runs[2]["previous_accepted_run_id"] = "CANONICAL-1"
        result = aggregate_sequence(runs, runs[0]["mandatory_suites"])
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))
        runs[2]["previous_accepted_run_id"] = "CANONICAL-2"
        runs[1]["intervening_canonical_attempts"] = ["REJECTED-CANONICAL-ATTEMPT"]
        result = aggregate_sequence(runs, runs[0]["mandatory_suites"])
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))

    def test_missing_durable_artifact_provenance_is_not_ready(self):
        runs = [accepted_run(f"CANONICAL-{index}") for index in range(1, 4)]
        del runs[1]["artifact_manifest_path"]
        result = aggregate_sequence(runs, runs[0]["mandatory_suites"])
        self.assertEqual((result.status, result.exit_code), ("NOT_READY", 1))

    def test_suite_summary_preserves_all_aligned_results(self):
        names = ("reality", "udp", "vless-encryption", "vless-encryption-0rtt", "xhttp")
        statuses = ("PASS", "PASS", "PASS", "FAIL", "PASS")
        items = suite_items(names, statuses)
        self.assertEqual([item["suite"] for item in items], list(names))
        self.assertEqual([item["status"] for item in items], list(statuses))

    def test_suite_summary_rejects_misaligned_inventory(self):
        with self.assertRaises(ValueError):
            suite_items(("reality", "udp"), ("PASS",))


if __name__ == "__main__":
    unittest.main()
