#!/usr/bin/env python3
"""Read rust-xray smoke logs without terminal color sequences."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def plain_text(path: Path) -> str:
    return ANSI_CSI.sub("", path.read_text(errors="replace"))


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        raise SystemExit("usage: log_helpers.py plain|normalize|contains|contains-since|matches|count PATH [PATTERN]")
    operation, path_text, *args = argv
    text = plain_text(Path(path_text))
    if operation == "plain" and not args:
        sys.stdout.write(text)
        return 0
    if operation == "normalize" and not args:
        Path(path_text).write_text(text)
        return 0
    if operation == "contains-since" and len(args) == 2:
        start_line = int(args[0])
        return 0 if args[1] in "".join(text.splitlines(keepends=True)[start_line:]) else 1
    if operation not in ("contains", "matches", "count") or len(args) != 1:
        raise SystemExit("contains, matches, and count require one pattern")
    pattern = args[0]
    if operation == "contains":
        return 0 if pattern in text else 1
    if operation == "matches":
        return 0 if re.search(pattern, text) else 1
    if operation == "count":
        print(len(re.findall(pattern, text)))
        return 0
    raise SystemExit(f"unknown operation: {operation}")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
