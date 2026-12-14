#!/usr/bin/env python3
"""Check that the preceding run released its resources before a new run."""
import argparse
import csv
import json
import re
from pathlib import Path


def audit(previous: Path, snapshot: Path) -> dict:
    errors = []
    summary = json.loads((previous / "cleanup-audit.json").read_text())
    status_ok = summary.get("status") == "PASS" or summary.get("resource_cleanup_status") == "PASS"
    if not status_ok or summary.get("resource_errors", summary.get("errors", [])):
        errors.append("previous stage resource audit was not PASS")
    with (previous / "process-wait-inventory.tsv").open() as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    for row in rows:
        if row.get("post_run_pid_state") != "ABSENT":
            errors.append(f"previous stage PID remains: {row.get('pid')} {row.get('post_run_pid_state')}")
    with (previous / "port-inventory.tsv").open() as source:
        ports = list(csv.DictReader(source, delimiter="\t"))
    for row in ports:
        if row.get("new_sockets") != "0" or row.get("current_sockets") != "0":
            errors.append(f"previous stage socket remains on port {row.get('port')}")
        external_count = int(row.get("external_sockets") or "0")
        for field in ("tcp_rebind", "udp_rebind", "ipv6_udp_rebind"):
            value = row.get(field)
            if value in ("PASS", "N/A"):
                continue
            if value == "EXTERNAL_OWNER_PRESENT" and external_count > 0:
                continue
            errors.append(f"previous stage {field}={value} on port {row.get('port')} external_sockets={external_count}")

    current = json.loads(snapshot.read_text())
    processes = current.get("processes", {})
    sockets = current.get("sockets", [])
    previous_pids = {row.get("pid") for row in rows}
    for pid in sorted(previous_pids):
        if pid in processes:
            errors.append(f"prior stage PID visible at start pid={pid} command={processes[pid]}")
    previous_ports = {int(row["port"]) for row in ports}
    external_path = previous / "external-socket-inventory.tsv"
    if external_path.exists():
        with external_path.open() as source:
            external_rows = list(csv.DictReader(source, delimiter="\t"))
    else:
        external_rows = []
    allowed_external = {
        (row.get("kind"), row.get("pid"), row.get("command"), row.get("address"))
        for row in external_rows
    }
    allowed_external_owners = {
        (row.get("pid"), row.get("command")) for row in external_rows
    }
    late_external_sockets = []
    for item in sockets:
        match = re.search(r":(\d+)(?:->.*)?$", item.get("address", ""))
        if match and int(match.group(1)) in previous_ports:
            identity = (item.get("kind"), item.get("pid"), item.get("command"), item.get("address"))
            owner = (item.get("pid"), item.get("command"))
            if identity in allowed_external:
                continue
            if owner in allowed_external_owners and item.get("pid") not in previous_pids:
                late_external_sockets.append({
                    **item,
                    "classification": "RECORDED_EXTERNAL_OWNER_NEW_SOCKET",
                })
                continue
            else:
                errors.append(f"prior stage or unexplained socket visible at start: {item}")
    return {
        "status": "PASS" if not errors else "FAIL",
        "previous_audit": str(previous),
        "previous_named_waits": len(rows),
        "previous_candidate_ports": len(ports),
        "pre_start_process_count": len(processes),
        "pre_start_socket_count": len(sockets),
        "recorded_external_owner_socket_activity": late_external_sockets,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("previous", type=Path)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = audit(args.previous, args.snapshot)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
