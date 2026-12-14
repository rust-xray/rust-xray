#!/usr/bin/env python3
"""Deterministic resource-audit tests for pre-existing unrelated sockets."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import audit_run


class AuditBaselineSocketTests(unittest.TestCase):
    def test_unrelated_sockets_are_recorded_without_becoming_stage_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "run"
            output = root / "cleanup-audit"
            root.mkdir()
            (root / "fixture-process-status.log").write_text(
                "canonical-fixture pid=200 signal=TERM wait_status=143 port=54323\n"
                "fixture-port-rebind=PASS\n"
            )
            status_lines = []
            for i, suite in enumerate(audit_run.SUITES):
                status_lines.append(f"suite_runner_start suite={suite} pid={100+i}\n")
                status_lines.append(f"suite_runner_wait suite={suite} pid={100+i} wait_status=0\n")
            (root / "process-status.log").write_text("".join(status_lines))
            (root / "xhttp").mkdir()
            (root / "xhttp" / "report.txt").write_text(
                "[mode packet-down]\nresult: UNSUPPORTED\nclassification: unsupported_mode\n"
            )
            (root / "endpoints.log").write_text(
                "unrelated baseline endpoint 127.0.0.1:54321\n"
                "stage-owned endpoint 127.0.0.1:54322\n"
            )
            baseline_path = Path(directory) / "baseline.json"
            baseline_path.write_text(json.dumps({
                "processes": {"7": "firefox"},
                "sockets": [{"kind": "udp", "pid": "7", "command": "firefox", "address": "*:54321"}],
            }))
            existing_socket = {"kind": "udp", "pid": "7", "command": "firefox", "address": "*:54321"}
            new_external_socket = {"kind": "udp", "pid": "7", "command": "firefox", "address": "192.168.30.220:54322"}
            with patch.object(audit_run, "processes", return_value={"7": "firefox"}), \
                 patch.object(audit_run, "sockets", return_value=[existing_socket, new_external_socket]), \
                 patch.object(audit_run, "bind", return_value="PASS"):
                self.assertEqual(audit_run.audit(root, baseline_path, output), 0)
            result = json.loads((output / "cleanup-audit.json").read_text())
            self.assertEqual(result["candidate_port_count"], 2)
            self.assertEqual(result["discovered_port_count"], 3)
            self.assertEqual(result["excluded_preexisting_ports"][0]["port"], 54321)
            self.assertEqual(result["excluded_preexisting_ports"][0]["preexisting_sockets"], [existing_socket])
            self.assertEqual(result["stage_owned_new_sockets"], [])
            self.assertEqual(result["port_inventory"][0]["current_sockets"], [])
            self.assertEqual(result["port_inventory"][0]["external_sockets"], [new_external_socket])
            external_rows = (output / "external-socket-inventory.tsv").read_text()
            self.assertIn("UNRELATED_SOCKET_ACTIVITY_DURING_RUN", external_rows)
            self.assertIn("192.168.30.220:54322", external_rows)


if __name__ == "__main__":
    unittest.main()
