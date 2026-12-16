#!/usr/bin/env python3
"""Summarize one AWS test run: summarize.py RUN_DIR

Reads RUN_DIR/inventory.json and RUN_DIR/scenarios.json (what should have run where) and RUN_DIR/results/<host>.tar (what did),
prints a table, writes RUN_DIR/summary.json. Exit 1 if anything FAILed or an expected result is
missing; XFAIL (a known limitation) does not fail the run, XPASS is reported so the xfail can go.
"""
import json
import os
import sys
import tarfile


def expected(host, v, scenarios):
    """The result directories each host should produce."""
    if v["expect"] == "unsupported":
        return ["unsupported"]
    modes = ["loopback", "serve"] if host in SERVERS else ["drive"]
    return [f"{m}-{sc['name']}" for m in modes for sc in scenarios]


def load(run_dir, host):
    """Unpack RUN_DIR/results/HOST.tar into RUN_DIR/results/HOST/ and return {result dir: result}."""
    tgz = os.path.join(run_dir, "results", f"{host}.tar")
    dest = os.path.join(run_dir, "results", host)
    if os.path.exists(tgz):
        with tarfile.open(tgz) as t:
            t.extractall(dest, filter="data")
    out, info = {}, {}
    if not os.path.isdir(dest):
        return out, info
    for name in sorted(os.listdir(dest)):
        p = os.path.join(dest, name, "result.json")
        if os.path.exists(p):
            out[name] = json.load(open(p))
    hp = os.path.join(dest, "host.txt")
    if os.path.exists(hp):
        info = dict(line.split("=", 1) for line in open(hp).read().splitlines() if "=" in line)
    return out, info


def detail(r):
    t, c = r.get("tool", {}), r.get("client", {})
    bits = []
    if "inbound" in t:
        bits.append(f"in={t['inbound']} out={t['outbound']} matched={t['matched']}")
    if c:
        bits.append(f"replies={c.get('received')}/{c.get('sent')}")
    if r.get("notes"):
        bits.append("note: " + "; ".join(r["notes"]))
    if r.get("failed"):
        bits.append("failed: " + "; ".join(r["failed"]))
    return "  ".join(bits)


def main():
    global SERVERS
    run_dir = sys.argv[1]
    inv = json.load(open(os.path.join(run_dir, "inventory.json")))
    groups = inv["all"]["children"]
    SERVERS = set(groups["servers"]["hosts"])
    hosts = {**groups["servers"]["hosts"], **groups["clients"]["hosts"]}
    scenarios = json.load(open(os.path.join(run_dir, "scenarios.json")))

    rows, summary = [], {"hosts": {}, "counts": {}}
    for host in sorted(hosts, key=lambda h: (hosts[h]["target"], h)):
        v = hosts[host]
        results, info = load(run_dir, host)
        summary["hosts"][host] = {"target": v["target"], **info, "results": results}
        for name in expected(host, v, scenarios):
            r = results.get(name)
            status = r["status"] if r else "FAIL"
            rows.append((v["target"], host.rsplit("-", 1)[-1], info.get("kernel", "?"), name, status,
                         detail(r) if r else "no result (host unreachable or test did not run)" +
                         (f"; console: results/{host}.console.txt"
                          if os.path.exists(os.path.join(run_dir, "results", f"{host}.console.txt")) else "")))
            summary["counts"][status] = summary["counts"].get(status, 0) + 1

    w = [max(len(str(r[i])) for r in rows + [("target", "role", "kernel", "test", "status", "")]) for i in range(5)]
    head = ("target", "role", "kernel", "test", "status")
    print("  ".join(h.ljust(w[i]) for i, h in enumerate(head)) + "  detail")
    for r in rows:
        print("  ".join(str(r[i]).ljust(w[i]) for i in range(5)) + "  " + r[5])
    print()
    for target in sorted({h["target"] for h in summary["hosts"].values()}):
        h = next((h for n, h in summary["hosts"].items() if h["target"] == target and n in SERVERS), {})
        print(f"{target}: {h.get('os', '?')}, kernel {h.get('kernel', '?')}, {h.get('version', '?')}")
    print()
    print("  ".join(f"{k}={v}" for k, v in sorted(summary["counts"].items())))
    json.dump(summary, open(os.path.join(run_dir, "summary.json"), "w"), indent=2)
    sys.exit(1 if summary["counts"].get("FAIL") else 0)


SERVERS = set()

if __name__ == "__main__":
    main()
