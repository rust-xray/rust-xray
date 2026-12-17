#!/usr/bin/env python3
"""Independent Go/Rust protobuf interoperability check for VLESS-5C."""

from __future__ import annotations

import subprocess
import os
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
GO_ORACLE = ROOT / "tests/interop/reverse_control_go_oracle"
GO_BINARY: Path | None = None
GO_ENV: dict[str, str] = {}


def run(command: list[str], cwd: Path = ROOT) -> str:
    result = subprocess.run(command, cwd=cwd, text=True, capture_output=True, env=GO_ENV or None)
    if result.stderr:
        print(result.stderr, end="")
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(command)}")
    return result.stdout.strip()


def go(*args: str) -> str:
    assert GO_BINARY is not None
    return run([str(GO_BINARY), *args])


def rust(*args: str) -> str:
    return run(["cargo", "run", "--quiet", "--example", "reverse_control_codec", "--", *args])


def check(state: str, expected_wire: str) -> None:
    random_hex = "abcd"
    go_wire = go("marshal", state, random_hex)
    assert go_wire == expected_wire, ("Go wire", state, go_wire, expected_wire)
    rust_decoded_go = rust("decode", go_wire)
    assert rust_decoded_go == f"state={state} random={random_hex}", rust_decoded_go

    rust_wire = rust("drain" if state == "1" else "active", random_hex)
    assert rust_wire == expected_wire, ("Rust wire", state, rust_wire, expected_wire)
    go_decoded_rust = go("unmarshal", rust_wire)
    assert go_decoded_rust == f"state={state} random={random_hex}", go_decoded_rust
    print(
        f"state={state} go_wire={go_wire} rust_decoded_go={rust_decoded_go} "
        f"rust_wire={rust_wire} go_decoded_rust={go_decoded_rust}"
    )


def main() -> None:
    global GO_BINARY, GO_ENV
    temp_dir = tempfile.TemporaryDirectory(prefix="vless-5c-go-oracle-")
    go_temp = Path(temp_dir.name)
    GO_BINARY = go_temp / "oracle"
    GO_ENV = os.environ.copy()
    GO_ENV["GOCACHE"] = str(go_temp / "cache")
    GO_ENV["GOPROXY"] = "off"
    run(["go", "build", "-o", str(GO_BINARY), "./cmd"], cwd=GO_ORACLE)

    check("0", "9a0602abcd")
    check("1", "08019a0602abcd")

    unknown_wire = go("marshal", "7", "ab")
    assert rust("decode", unknown_wire) == "state=7 random=ab"
    rust_unknown = rust("decode", "08079a0601ab")
    assert go("unmarshal", "08079a0601ab") == rust_unknown
    print(f"unknown_enum_go_rust={rust_unknown}")

    print("Go protobuf oracle: google.golang.org/protobuf v1.36.12")
    print("Go generated message: pinned Xray-core app/reverse/config.pb.go")
    print("cross-language protobuf checks: PASS")
    temp_dir.cleanup()


if __name__ == "__main__":
    main()
