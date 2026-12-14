#!/usr/bin/env python3
"""Capture before/after process and socket inventories for one canonical run."""
import argparse
import json
import re
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SUITES = ("reality", "udp", "vless-encryption", "vless-encryption-0rtt",
          "vless-encryption-0rtt-random", "xhttp")
PROCESS_RE = re.compile(r"(?:process cleanup: (?P<a>.*?) pid=|process_cleanup: name=(?P<b>.*?) pid=)(?P<pid>\d+) signal=(?P<signal>\w+) wait_exit=(?P<wait>\d+)")
ENDPOINT_RES = (re.compile(r"(?:127\.0\.0\.1|localhost):(?P<port>\d{2,5})"),
                re.compile(r"\[::1\]:(?P<port>\d{2,5})"),
                re.compile(r"(?<!\d)::1:(?P<port>\d{2,5})"))
ASSIGN_RE = re.compile(r"(?:port|PORT|echo|multi|dns|stun|block|api|socks|server)[-_ ]?(?:port)?[=: ](?P<port>\d{2,5})")


def run(args):
    p = subprocess.run(args, text=True, capture_output=True)
    if p.returncode not in (0, 1):
        raise RuntimeError(f"{args!r}: {p.returncode}: {p.stderr.strip()}")
    return p.stdout


def processes():
    result = {}
    for line in run(["ps", "-Ao", "pid=,comm="]).splitlines():
        part = line.strip().split(None, 1)
        if len(part) == 2 and part[0].isdigit():
            result[part[0]] = part[1]
    return result


def process_commandline(pid):
    return run(["ps", "-p", str(pid), "-o", "command="]).strip()


def sockets():
    rows = set()
    for kind, args in (("tcp_listen", ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn"]),
                       ("udp", ["lsof", "-nP", "-iUDP", "-Fpcn"])):
        pid = command = ""
        for line in run(args).splitlines():
            if line.startswith("p"):
                pid = line[1:]
            elif line.startswith("c"):
                command = line[1:]
            elif line.startswith("n") and pid:
                rows.add((kind, pid, command, line[1:]))
    return [dict(kind=k, pid=p, command=c, address=a) for k, p, c, a in sorted(rows)]


def snapshot(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"captured_at": datetime.now(timezone.utc).isoformat(),
                                "processes": processes(), "sockets": sockets()}, indent=2) + "\n")


def port_of(address):
    m = re.search(r":(\d+)(?:->.*)?$", address)
    return int(m.group(1)) if m else None


def bind(port, kind, family=socket.AF_INET):
    sock = socket.socket(family, kind)
    try:
        if kind == socket.SOCK_STREAM:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("::1", port) if family == socket.AF_INET6 else ("127.0.0.1", port))
        if kind == socket.SOCK_STREAM:
            sock.listen(1)
        return "PASS"
    except OSError as exc:
        return f"FAIL {exc}"
    finally:
        sock.close()


def audit(root, baseline_path, output):
    baseline = json.loads(baseline_path.read_text())
    before = {(x["kind"], x["pid"], x["command"], x["address"]) for x in baseline["sockets"]}
    before_pids = baseline["processes"]
    errors, wait_rows, wait_index, ports, ipv6_ports = [], [], {}, set(), set()
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".log", ".txt", ".report"}:
            continue
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            m = PROCESS_RE.search(line)
            if m:
                row = {"label": m.group("a") or m.group("b"), "pid": int(m.group("pid")),
                       "signal": m.group("signal"), "wait_status": int(m.group("wait")),
                       "artifact": str(path.relative_to(root)), "line": str(number)}
                identity = (row["label"], row["pid"], row["signal"], row["wait_status"])
                if identity in wait_index:
                    existing = wait_index[identity]
                    existing["artifact"] += ";" + row["artifact"]
                    existing["line"] += ";" + row["line"]
                else:
                    wait_index[identity] = row
            for index, pat in enumerate(ENDPOINT_RES + (ASSIGN_RE,)):
                for match in pat.finditer(line):
                    value = int(match.group("port"))
                    if 1024 <= value <= 65535:
                        ports.add(value)
                        if index in (1, 2):
                            ipv6_ports.add(value)
    wait_rows.extend(wait_index.values())
    status_path = root / "process-status.log"
    starts, waits = {}, {}
    if status_path.exists():
        for line in status_path.read_text(errors="replace").splitlines():
            m = re.fullmatch(r"suite_runner_start suite=(\S+) pid=(\d+)", line)
            if m:
                starts[m.group(1)] = int(m.group(2))
            m = re.fullmatch(r"suite_runner_wait suite=(\S+) pid=(\d+) wait_status=(\d+)", line)
            if m:
                waits[m.group(1)] = (int(m.group(2)), int(m.group(3)))
    if tuple(starts) != SUITES or set(waits) != set(SUITES):
        errors.append(f"suite runner inventory mismatch starts={tuple(starts)} waits={tuple(waits)}")
    for name in SUITES:
        if name in starts and name in waits:
            pid, code = waits[name]
            if pid != starts[name] or code != 0:
                errors.append(f"suite runner {name} wait mismatch/status={code}")
            wait_rows.append({"label": f"suite runner {name}", "pid": pid, "signal": "none",
                              "wait_status": code, "artifact": "process-status.log", "line": 0})
    xhttp_report = root / "xhttp" / "report.txt"
    xhttp_text = xhttp_report.read_text(errors="replace") if xhttp_report.exists() else ""
    expected_packet_down = bool(re.search(
        r"\[mode packet-down\]\s*result: UNSUPPORTED\s*classification: unsupported_mode",
        xhttp_text,
    ))
    fixture_path = root / "fixture-process-status.log"
    fixture_text = fixture_path.read_text(errors="replace") if fixture_path.exists() else ""
    fixture = re.search(r"canonical-fixture pid=(\d+) signal=(\w+) wait_status=(\d+) port=(\d+)", fixture_text)
    if not fixture or (fixture.group(2), int(fixture.group(3))) != ("TERM", 143):
        errors.append("canonical fixture TERM/143 wait status missing")
    else:
        ports.add(int(fixture.group(4)))
        wait_rows.append({"label": "canonical-fixture", "pid": int(fixture.group(1)), "signal": "TERM",
                          "wait_status": 143, "artifact": "fixture-process-status.log", "line": 1})
    if "fixture-port-rebind=PASS" not in fixture_text:
        errors.append("canonical fixture TCP rebind did not pass")
    expected_negative_waits = [
        row for row in wait_rows
        if row["label"] == "official Xray client"
        and "xhttp/process-status.log" in row["artifact"].split(";")
        and row["wait_status"] == 23
    ]
    expected_packet_down_pids = {row["pid"] for row in expected_negative_waits}
    expected_packet_down_wait = expected_packet_down and len(expected_packet_down_pids) == 1
    if expected_negative_waits and not expected_packet_down_wait:
        errors.append("XHTTP client exit 23 was not uniquely matched to expected packet-down rejection")
    for row in wait_rows:
        if row["signal"] == "KILL":
            errors.append(f"unexpected process cleanup: {row['label']} pid={row['pid']} signal={row['signal']} wait={row['wait_status']}")
        elif row["wait_status"] == 143:
            if row["signal"] != "TERM" or not re.search(r"fixture|target|services|DNS", row["label"], re.IGNORECASE):
                errors.append(f"unclassified SIGTERM wait status: {row['label']} pid={row['pid']}")
            else:
                row["classification"] = "EXPECTED_INTENTIONAL_FIXTURE_SIGTERM"
        elif row["wait_status"] not in (0, 143):
            expected_negative = (
                expected_packet_down_wait
                and row["pid"] in expected_packet_down_pids
                and row["label"] == "official Xray client"
                and row["wait_status"] == 23
            )
            row["classification"] = "EXPECTED_NEGATIVE_PACKET_DOWN" if expected_negative else "UNEXPECTED"
            if not expected_negative:
                errors.append(f"unexpected process cleanup: {row['label']} pid={row['pid']} signal={row['signal']} wait={row['wait_status']}")
    after_processes, after_sockets = processes(), sockets()
    after = {(x["kind"], x["pid"], x["command"], x["address"]) for x in after_sockets}
    owned = {str(row["pid"]) for row in wait_rows}

    def stage_owned_socket(item):
        pid = str(item["pid"])
        if pid in owned:
            return True
        if pid in before_pids and after_processes.get(pid) == before_pids[pid]:
            return False
        command = process_commandline(pid).lower()
        return any(marker in command for marker in (
            "/target/release/rust-xray", "/official-client/xray", "/scripts/live_", "/vless4f6/"
        ))

    stage_sockets_after = [x for x in after_sockets if stage_owned_socket(x)]
    external_sockets_after = [x for x in after_sockets if not stage_owned_socket(x)]
    new_global_sockets = [dict(kind=k, pid=p, command=c, address=a) for k,p,c,a in sorted(after-before)]
    stage_owned_new_sockets = [x for x in new_global_sockets if stage_owned_socket(x)]
    external_new_sockets = [x for x in new_global_sockets if not stage_owned_socket(x)]
    if stage_owned_new_sockets:
        errors.append(f"new stage-owned global sockets remain: {stage_owned_new_sockets}")
    port_rows = []
    for row in wait_rows:
        pid = str(row["pid"])
        state = after_processes.get(pid)
        row["post_run_pid_state"] = ("ABSENT" if state is None else
            f"PREEXISTING_UNRELATED:{state}" if before_pids.get(pid) == state else f"PID_REUSED_OR_SURVIVING:{state}")
        if state is not None and before_pids.get(pid) != state:
            errors.append(
                f"waited stage PID remains visible or was reused pid={pid} label={row['label']} state={state}"
            )
    excluded_preexisting_ports = []
    for port in sorted(ports):
        existing = [x for x in baseline["sockets"] if port_of(x["address"]) == port]
        current = [x for x in after_sockets if port_of(x["address"]) == port]
        stage_current = [x for x in current if stage_owned_socket(x)]
        external_current = [x for x in current if not stage_owned_socket(x)]
        added = [x for x in stage_current if (x["kind"], x["pid"], x["command"], x["address"]) not in before]
        if existing and not stage_current:
            excluded_preexisting_ports.append({"port": port, "preexisting_sockets": existing,
                                               "classification": "UNRELATED_SOCKET_PRESENT_BEFORE_RUN"})
            continue
        tcp, udp = bind(port, socket.SOCK_STREAM), bind(port, socket.SOCK_DGRAM)
        ipv6_udp = bind(port, socket.SOCK_DGRAM, socket.AF_INET6) if port in ipv6_ports else "N/A"
        if added:
            errors.append(f"new stage-owned socket remains on candidate port {port}: {added}")
        if tcp.startswith("FAIL"):
            if external_current:
                tcp = "EXTERNAL_OWNER_PRESENT"
            else:
                errors.append(f"TCP rebind failed port {port}: {tcp}")
        if udp.startswith("FAIL"):
            if external_current:
                udp = "EXTERNAL_OWNER_PRESENT"
            else:
                errors.append(f"UDP rebind failed port {port}: {udp}")
        if ipv6_udp.startswith("FAIL"):
            if external_current:
                ipv6_udp = "EXTERNAL_OWNER_PRESENT"
            else:
                errors.append(f"IPv6 UDP rebind failed port {port}: {ipv6_udp}")
        port_rows.append({"port": port, "current_sockets": stage_current, "new_since_baseline": added,
                          "external_sockets": external_current,
                          "tcp_rebind": tcp, "udp_rebind": udp, "ipv6_udp_rebind": ipv6_udp})
    if not ports:
        errors.append("no candidate local stage ports were inventoried")
    output.mkdir(parents=True, exist_ok=True)
    with (output / "process-wait-inventory.tsv").open("w") as f:
        f.write("label\tpid\tsignal\twait_status\tclassification\tpost_run_pid_state\tartifact\tline\n")
        for row in wait_rows:
            f.write("\t".join(str(row.get(k, "")) for k in ("label", "pid", "signal", "wait_status", "classification", "post_run_pid_state", "artifact", "line")) + "\n")
    with (output / "port-inventory.tsv").open("w") as f:
        f.write("port\ttcp_rebind\tudp_rebind\tipv6_udp_rebind\tnew_sockets\tcurrent_sockets\texternal_sockets\n")
        for row in port_rows:
            f.write(f"{row['port']}\t{row['tcp_rebind']}\t{row['udp_rebind']}\t{row['ipv6_udp_rebind']}\t{len(row['new_since_baseline'])}\t{len(row['current_sockets'])}\t{len(row['external_sockets'])}\n")
    external_activity = {}
    for item in external_sockets_after:
        port = port_of(item["address"])
        if item in external_new_sockets or port in ports:
            identity = (item["kind"], item["pid"], item["command"], item["address"])
            external_activity[identity] = {
                "kind": item["kind"], "pid": item["pid"], "command": item["command"],
                "address": item["address"],
                "classification": "UNRELATED_SOCKET_ACTIVITY_DURING_RUN" if identity in {
                    (x["kind"], x["pid"], x["command"], x["address"]) for x in external_new_sockets
                } else "PREEXISTING_UNRELATED_SOCKET",
            }
    for item in external_new_sockets:
        identity = (item["kind"], item["pid"], item["command"], item["address"])
        external_activity.setdefault(identity, {**item, "classification": "UNRELATED_SOCKET_ACTIVITY_DURING_RUN"})
    external_rows = list(external_activity.values())
    with (output / "external-socket-inventory.tsv").open("w") as f:
        f.write("kind\tpid\tcommand\taddress\tclassification\n")
        for row in external_rows:
            f.write("\t".join(str(row[k]) for k in ("kind", "pid", "command", "address", "classification")) + "\n")
    result = {"status": "PASS" if not errors else "FAIL", "audited_at": datetime.now(timezone.utc).isoformat(),
              "named_wait_count": len(wait_rows), "candidate_port_count": len(port_rows),
              "discovered_port_count": len(ports),
              "audited_owned_port_count": len(port_rows),
              "excluded_preexisting_ports": excluded_preexisting_ports,
              "new_global_sockets": new_global_sockets,
              "stage_owned_new_sockets": stage_owned_new_sockets,
              "unrelated_socket_activity": external_rows,
              "errors": errors, "port_inventory": port_rows}
    (output / "cleanup-audit.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: result[k] for k in ("status", "named_wait_count", "candidate_port_count", "errors")}, indent=2))
    return 0 if not errors else 1


def main():
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest="command", required=True)
    p = subs.add_parser("snapshot"); p.add_argument("output", type=Path)
    p = subs.add_parser("audit"); p.add_argument("root", type=Path); p.add_argument("baseline", type=Path); p.add_argument("output", type=Path)
    args = parser.parse_args()
    return (snapshot(args.output) or 0) if args.command == "snapshot" else audit(args.root, args.baseline, args.output)

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"audit error: {exc}", file=sys.stderr)
        raise SystemExit(2)
