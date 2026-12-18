import importlib.util
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch


HARNESS_PATH = Path(__file__).resolve().parents[1] / "vless_5c" / "official_reverse_interop.py"
SPEC = importlib.util.spec_from_file_location("official_reverse_interop", HARNESS_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load VLESS-5C harness: {HARNESS_PATH}")
HARNESS = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = HARNESS
SPEC.loader.exec_module(HARNESS)


class EofSocket:
    def settimeout(self, _timeout):
        pass

    def recv(self, _length):
        return b""


class ReadyClient:
    def exchange(self, payload, _deadline):
        return payload

    def close(self):
        pass


class Vless5cHarnessTests(unittest.TestCase):
    def test_h01_first_measured_exchange_failure_is_terminal(self):
        counters = HARNESS.ExchangeCounters()
        calls = []

        class FakeClient:
            def exchange(self, payload, _deadline):
                calls.append("response")
                return payload

            def close(self):
                pass

        def first_connect_fails(*_args, **_kwargs):
            calls.append(1)
            if len(calls) == 1:
                raise HARNESS.ExchangeFailure("connection_failure", "refused")
            return FakeClient()

        with patch.object(HARNESS.SocksClient, "connect", side_effect=first_connect_fails):
            with self.assertRaises(HARNESS.ExchangeFailure):
                HARNESS.measured_socks_exchange(
                    1,
                    2,
                    b"payload",
                    counters,
                    1,
                    time.monotonic() + 2,
                )
        self.assertEqual(calls, [1])
        self.assertEqual(counters.attempted_exchanges, 1)
        self.assertEqual(counters.failed_exchanges, 1)
        self.assertEqual(counters.connection_failures, 1)
        self.assertEqual(counters.measured_retries, 0)

    def test_h02_intermediate_failure_stops_later_measured_exchanges(self):
        counters = HARNESS.ExchangeCounters()
        calls = []

        def measure(payload):
            calls.append(payload)
            logical_exchange = len(calls)
            return HARNESS.measured_exchange(
                payload,
                lambda: (
                    payload
                    if logical_exchange == 1
                    else (_ for _ in ()).throw(
                        HARNESS.ExchangeFailure("connection_reset", "reset")
                    )
                ),
                counters,
                logical_exchange,
            )

        with self.assertRaises(HARNESS.ExchangeFailure):
            HARNESS.measured_payload_sequence(
                [b"first", b"second", b"third"], measure
            )
        self.assertEqual(calls, [b"first", b"second"])
        self.assertEqual(counters.successful_exchanges, 1)
        self.assertEqual(counters.failed_exchanges, 1)
        self.assertEqual(counters.measured_retries, 0)

    def test_h03_corrupt_payload_is_not_replaced_by_a_successful_retry(self):
        counters = HARNESS.ExchangeCounters()
        calls = []

        class CorruptThenGoodClient:
            def exchange(self, payload, _deadline):
                calls.append(payload)
                return b"bad!" if len(calls) == 1 else payload

            def close(self):
                pass

        with patch.object(
            HARNESS.SocksClient, "connect", return_value=CorruptThenGoodClient()
        ):
            with self.assertRaises(HARNESS.ExchangeFailure) as raised:
                HARNESS.measured_socks_exchange(
                    1,
                    2,
                    b"good",
                    counters,
                    1,
                    time.monotonic() + 2,
                )
        self.assertEqual(raised.exception.category, "payload_mismatch")
        self.assertEqual(calls, [b"good"])
        self.assertEqual(counters.payload_mismatches, 1)
        self.assertEqual(counters.measured_retries, 0)

    def test_h04_unexpected_eof_during_payload_is_classified(self):
        with self.assertRaises(HARNESS.ExchangeFailure) as raised:
            HARNESS.recv_exact(EofSocket(), 4, time.monotonic() + 1, "payload")
        self.assertEqual(raised.exception.category, "unexpected_eof")

    def test_h05_measured_timeout_fails_without_retry(self):
        counters = HARNESS.ExchangeCounters()

        class TimeoutClient:
            def exchange(self, _payload, _deadline):
                raise HARNESS.ExchangeFailure("timeout", "deadline")

            def close(self):
                pass

        with patch.object(HARNESS.SocksClient, "connect", return_value=TimeoutClient()):
            with self.assertRaises(HARNESS.ExchangeFailure):
                HARNESS.measured_socks_exchange(
                    1,
                    2,
                    b"payload",
                    counters,
                    1,
                    time.monotonic() + 2,
                )
        self.assertEqual(counters.timeouts, 1)
        self.assertEqual(counters.attempted_exchanges, 1)
        self.assertEqual(counters.measured_retries, 0)

    def test_h06_connection_reset_fails_without_retry(self):
        counters = HARNESS.ExchangeCounters()

        with patch.object(
            HARNESS.SocksClient,
            "connect",
            side_effect=ConnectionResetError("peer reset"),
        ):
            with self.assertRaises(HARNESS.ExchangeFailure):
                HARNESS.measured_socks_exchange(
                    1,
                    2,
                    b"payload",
                    counters,
                    1,
                    time.monotonic() + 2,
                )
        self.assertEqual(counters.connection_resets, 1)
        self.assertEqual(counters.attempted_exchanges, 1)
        self.assertEqual(counters.measured_retries, 0)

    def test_h07_readiness_retries_are_separate_from_measured_success(self):
        counters = HARNESS.ExchangeCounters()
        with patch.object(
            HARNESS.SocksClient,
            "connect",
            side_effect=[
                HARNESS.ExchangeFailure("connection_failure", "starting"),
                ReadyClient(),
            ],
        ):
            result = HARNESS.readiness_probe(
                [], 1, 2, b"ready", time.monotonic() + 2, counters
            )
        self.assertTrue(result["exact"])
        self.assertEqual(counters.readiness_retries, 1)
        self.assertEqual(len(counters.readiness_failures), 1)
        self.assertEqual(counters.attempted_exchanges, 0)
        self.assertEqual(counters.successful_exchanges, 0)
        HARNESS.measured_exchange(b"measured", lambda: b"measured", counters, 1)
        self.assertEqual(counters.attempted_exchanges, 1)
        self.assertEqual(counters.successful_exchanges, 1)

    def test_h08_short_payload_is_unexpected_eof(self):
        counters = HARNESS.ExchangeCounters()
        class ShortClient:
            def exchange(self, _payload, _deadline):
                return b"lon"

            def close(self):
                pass

        with self.assertRaises(HARNESS.ExchangeFailure) as raised:
            with patch.object(HARNESS.SocksClient, "connect", return_value=ShortClient()):
                HARNESS.measured_socks_exchange(
                    1,
                    2,
                    b"long",
                    counters,
                    1,
                    time.monotonic() + 2,
                )
        self.assertEqual(raised.exception.category, "unexpected_eof")
        self.assertEqual(counters.unexpected_eof, 1)

    def test_h09_same_length_incorrect_payload_is_mismatch(self):
        counters = HARNESS.ExchangeCounters()
        class IncorrectClient:
            def exchange(self, _payload, _deadline):
                return b"evil"

            def close(self):
                pass

        with self.assertRaises(HARNESS.ExchangeFailure) as raised:
            with patch.object(
                HARNESS.SocksClient, "connect", return_value=IncorrectClient()
            ):
                HARNESS.measured_socks_exchange(
                    1,
                    2,
                    b"good",
                    counters,
                    1,
                    time.monotonic() + 2,
                )
        self.assertEqual(raised.exception.category, "payload_mismatch")
        self.assertEqual(counters.payload_mismatches, 1)

    def test_h10_negotiation_failure_after_readiness_is_measured_failure(self):
        counters = HARNESS.ExchangeCounters()
        with patch.object(HARNESS.SocksClient, "connect", return_value=ReadyClient()):
            HARNESS.readiness_probe(
                [], 1, 2, b"ready", time.monotonic() + 1, counters
            )
        with self.assertRaises(HARNESS.ExchangeFailure):
            HARNESS.measured_exchange(
                b"payload",
                lambda: (_ for _ in ()).throw(
                    HARNESS.ExchangeFailure("negotiation_failure", "bad SOCKS reply")
                ),
                counters,
                1,
            )
        self.assertEqual(counters.successful_exchanges, 0)
        self.assertEqual(counters.negotiation_failures, 1)
        self.assertEqual(counters.readiness_retries, 0)

    def test_h11_shutdown_before_payload_completion_is_eof(self):
        with self.assertRaises(HARNESS.ExchangeFailure) as raised:
            HARNESS.recv_exact(EofSocket(), 8, time.monotonic() + 1, "payload")
        self.assertEqual(raised.exception.category, "unexpected_eof")

    def test_h12_measured_failure_is_durable_and_case_exit_is_nonzero(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            counter_path = root / "measured-failure.json"
            report_path = root / "case-failures.json"
            counters = HARNESS.ExchangeCounters(failure_record_path=counter_path)

            def failing_runner(_name, _portal, _bridge, _stress):
                HARNESS.measured_exchange(
                    b"payload",
                    lambda: (_ for _ in ()).throw(
                        HARNESS.ExchangeFailure("unexpected_eof", "short response")
                    ),
                    counters,
                    1,
                )

            cases = [("H12", "rust", "rust", False)]
            _results, failures, exit_code = HARNESS.execute_cases(
                cases, failing_runner, report_path
            )
            self.assertEqual(exit_code, 1)
            self.assertEqual(len(failures), 1)
            self.assertTrue(counter_path.is_file())
            self.assertTrue(report_path.is_file())
            self.assertEqual(json.loads(counter_path.read_text())["failed_exchanges"], 1)
            self.assertEqual(len(json.loads(report_path.read_text())["failures"]), 1)

    def test_preexisting_parent_is_not_misclassified_as_replacement(self):
        text = "\n".join(
            [
                'parent_id=1 control_state="ACTIVE" Reverse portal parent registration committed',
                'parent_id=2 control_state="ACTIVE" Reverse portal parent registration committed',
                'parent_id=1 Reverse portal sent terminal DRAIN control message',
            ]
        )
        evidence = HARNESS.ordered_replacement_evidence(text, "portal")
        self.assertIsNotNone(evidence)
        self.assertEqual(evidence["inventory_at_drain"], [1, 2])
        self.assertIsNone(evidence["replacement"])

    def test_distinct_parent_after_drain_is_ordered_replacement(self):
        text = "\n".join(
            [
                'parent_id=1 control_state="ACTIVE" Reverse portal parent registration committed',
                'parent_id=1 Reverse portal sent terminal DRAIN control message',
                'parent_id=2 control_state="ACTIVE" Reverse portal parent registration committed',
                'parent_id=2 control_state="ACTIVE" Reverse portal sent ACTIVE control heartbeat',
            ]
        )
        evidence = HARNESS.ordered_replacement_evidence(text, "portal")
        self.assertIsNotNone(evidence)
        self.assertEqual(evidence["inventory_at_drain"], [1])
        self.assertEqual(evidence["replacement"]["parent_id"], 2)

    def test_official_reference_control_replacement_stays_unattributed(self):
        portal = "\n".join(
            [
                "common/mux: dispatching request to udp:reverse:0",
                "common/mux: dispatching request to udp:reverse:0",
            ]
        )
        bridge = "\n".join(
            [
                "common/mux: received request for udp:reverse:0",
                *["common/mux: received request for tcp:127.0.0.1:1234"] * 257,
                "common/mux: session 1 ends. > io: read/write on closed pipe",
                "common/mux: received request for udp:reverse:0",
            ]
        )
        evidence = HARNESS.official_reference_lifecycle_evidence(portal, bridge, 257)
        self.assertTrue(evidence["replacement_control_after_control_end"])
        self.assertEqual(evidence["classification"], "REFERENCE_ONLY_UNATTRIBUTED")
        self.assertFalse(evidence["direct_drain_state_observed"])
        self.assertFalse(evidence["direct_parent_registration_identity_observed"])
        self.assertFalse(evidence["direct_child_to_parent_attribution_observed"])

    def test_official_reference_without_ordered_control_end_is_not_replacement(self):
        portal = "common/mux: dispatching request to udp:reverse:0"
        bridge = "\n".join(
            [
                "common/mux: received request for udp:reverse:0",
                "common/mux: received request for udp:reverse:0",
                "common/mux: received request for tcp:127.0.0.1:1234",
            ]
        )
        evidence = HARNESS.official_reference_lifecycle_evidence(portal, bridge, 257)
        self.assertFalse(evidence["replacement_control_after_control_end"])

    def test_rust_bridge_resource_counters_require_bounded_and_zero_cleanup(self):
        bridge = "\n".join(
            [
                'Reverse bridge worker task spawned worker_id=1 owned_workers=1 pending_dials=1',
                'Reverse bridge worker task spawned worker_id=2 owned_workers=2 pending_dials=1',
                'Reverse parent resources cleaned up reverse_parent_id=1 mux_parent_id=1 remaining_application_sessions=0 remaining_control_sessions=0',
                'Reverse parent resources cleaned up reverse_parent_id=2 mux_parent_id=2 remaining_application_sessions=0 remaining_control_sessions=0',
                'Reverse bridge supervisor stopped remaining_owned_workers=0 remaining_parent_tasks=0',
            ]
        )
        counters = HARNESS.rust_bridge_resource_counters(bridge, 2, 2)
        self.assertTrue(counters["resource_evidence_complete"])
        self.assertEqual(counters["maximum_simultaneous_owned_workers"], 2)
        self.assertEqual(counters["maximum_pending_dials"], 1)
        self.assertEqual(counters["premature_parent_terminations"], 0)
        self.assertEqual(counters["interrupted_healthy_application_children"], 0)
        self.assertEqual(counters["remaining_owned_workers"], 0)
        self.assertEqual(counters["remaining_parent_tasks"], 0)
        self.assertEqual(counters["remaining_application_sessions"], 0)
        self.assertEqual(counters["remaining_control_sessions"], 0)

    def test_rust_bridge_resource_counters_reject_missing_shutdown_evidence(self):
        bridge = "Reverse bridge worker task spawned worker_id=1 owned_workers=1 pending_dials=1"
        counters = HARNESS.rust_bridge_resource_counters(bridge, 1, 1)
        self.assertFalse(counters["resource_evidence_complete"])


if __name__ == "__main__":
    unittest.main()
