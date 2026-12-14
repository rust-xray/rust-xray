#!/usr/bin/env python3
"""Regression tests for transition between consecutive canonical runs."""
import csv
import json
import tempfile
import unittest
from pathlib import Path

import prestart_resources


class PrestartResourceTests(unittest.TestCase):
    def test_only_exactly_recorded_unrelated_socket_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            previous = root / "previous"
            previous.mkdir()
            (previous / "cleanup-audit.json").write_text(json.dumps({
                "status": "FAIL",
                "resource_cleanup_status": "PASS",
                "suite_acceptance_status": "FAIL",
                "resource_errors": [],
            }))
            (previous / "process-wait-inventory.tsv").write_text(
                "label\tpid\tsignal\twait_status\tclassification\tpost_run_pid_state\n"
                "runner\t100\tnone\t0\t\tABSENT\n"
            )
            (previous / "port-inventory.tsv").write_text(
                "port\ttcp_rebind\tudp_rebind\tipv6_udp_rebind\tnew_sockets\tcurrent_sockets\texternal_sockets\n"
                "54321\tPASS\tEXTERNAL_OWNER_PRESENT\tN/A\t0\t0\t1\n"
            )
            (previous / "external-socket-inventory.tsv").write_text(
                "kind\tpid\tcommand\taddress\tclassification\n"
                "udp\t7\tfirefox\t192.168.30.220:54321\tUNRELATED_SOCKET_ACTIVITY_DURING_RUN\n"
            )
            snapshot = root / "snapshot.json"
            snapshot.write_text(json.dumps({
                "processes": {"7": "firefox"},
                "sockets": [{"kind": "udp", "pid": "7", "command": "firefox", "address": "192.168.30.220:54321"}],
            }))
            result = prestart_resources.audit(previous, snapshot)
            self.assertEqual(result["status"], "PASS")
            self.assertEqual(result["recorded_external_owner_socket_activity"], [])

            snapshot.write_text(json.dumps({
                "processes": {"7": "firefox"},
                "sockets": [{"kind": "udp", "pid": "7", "command": "firefox", "address": "192.168.30.221:54321"}],
            }))
            result = prestart_resources.audit(previous, snapshot)
            self.assertEqual(result["status"], "PASS")
            self.assertEqual(result["recorded_external_owner_socket_activity"][0]["classification"],
                             "RECORDED_EXTERNAL_OWNER_NEW_SOCKET")

            snapshot.write_text(json.dumps({
                "processes": {"7": "firefox", "8": "rust-xray", "100": "stale-shell"},
                "sockets": [
                    {"kind": "udp", "pid": "7", "command": "firefox", "address": "192.168.30.220:54321"},
                    {"kind": "tcp_listen", "pid": "8", "command": "rust-xray", "address": "127.0.0.1:54321"},
                ],
            }))
            result = prestart_resources.audit(previous, snapshot)
            self.assertEqual(result["status"], "FAIL")
            self.assertTrue(any("prior stage PID visible" in error for error in result["errors"]))
            self.assertTrue(any("unexplained socket visible" in error for error in result["errors"]))


if __name__ == "__main__":
    unittest.main()
