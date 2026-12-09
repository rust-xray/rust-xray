import unittest

from acceptance import aggregate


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


if __name__ == "__main__":
    unittest.main()
