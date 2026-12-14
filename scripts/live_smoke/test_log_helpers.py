#!/usr/bin/env python3
"""Deterministic checks for terminal-color-safe smoke log parsing."""

import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from log_helpers import main, plain_text


class PlainTextTests(unittest.TestCase):
    def test_strips_tracing_color_sequences_inside_structured_fields(self) -> None:
        log = "\x1b[2mDEBUG\x1b[0m command\x1b[2m=\x1b[0mUdp target\x1b[2m=\x1b[0m[::1]:64000\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "server.log"
            path.write_text(log)
            self.assertEqual(plain_text(path), "DEBUG command=Udp target=[::1]:64000\n")

    def test_preserves_non_ansi_text(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "server.log"
            path.write_text("VLESS UDP route selected\n")
            self.assertEqual(plain_text(path), "VLESS UDP route selected\n")

    def test_queries_normalized_text_without_a_grep_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "server.log"
            path.write_text("first\ncommand\x1b[2m=\x1b[0mUdp target\x1b[2m=\x1b[0m[::1]:64000\n")
            self.assertEqual(main(["contains", str(path), "command=Udp"]), 0)
            self.assertEqual(main(["contains-since", str(path), "1", "command=Udp"]), 0)
            self.assertEqual(main(["matches", str(path), r"target=\[::1\]:64000"]), 0)
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["count", str(path), "command=Udp"]), 0)
            self.assertEqual(output.getvalue(), "1\n")

    def test_contains_reads_large_logs_without_a_producer_pipe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "server.log"
            path.write_text('transport="xhttp"\n' + ("x" * 200_000))
            self.assertEqual(main(["contains", str(path), 'transport="xhttp"']), 0)


if __name__ == "__main__":
    unittest.main()
