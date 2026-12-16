#!/usr/bin/env python3
"""On-host end-to-end test of ebpf-fix-latency-tool (runs as root on the instance under test).

  host_test.py unsupported --tool BIN --out DIR
  host_test.py loopback    --tool BIN --scenarios JSON --out DIR
  host_test.py serve       --tool BIN --scenarios JSON --out DIR [--iface NAME]
  host_test.py drive       --host IP  --scenarios JSON --out DIR

JSON (inline, or a file name) is a list of {"name", "port", "count", "rate", "batch", "xfail"?}. Each scenario writes
DIR/<mode>-<name>/result.json; "serve" runs the tool and server.py, "drive" runs client.py against
it from another host (they meet on the scenario's port). Exit code is 0 unless something FAILed.
"""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LOAD = os.path.join(HERE, "test-load")   # client.py / server.py are copied next to this script


def sh(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout


def default_iface():
    m = re.search(r"\bdev (\S+)", sh("ip", "-o", "route", "show", "default"))
    if not m:
        sys.exit("no default route: pass --iface")
    return m.group(1)


def tool_attached(iface):
    return "handle_ingress" in sh("tc", "filter", "show", "dev", iface, "ingress")


def tool_leftovers(iface):
    return [d for d in ("ingress", "egress") if "handle_" in sh("tc", "filter", "show", "dev", iface, d)]


def write_json(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)


class Tool:
    """ebpf-fix-latency-tool watching one port; stopped with SIGINT, like Ctrl+C."""

    def __init__(self, binary, iface, port, d, cap_s):
        self.iface, self.d = iface, d
        self.log = open(os.path.join(d, "tool.log"), "w")
        self.p = subprocess.Popen([binary, "-i", iface, "-p", str(port), "-r", "1", "-d", str(int(cap_s)),
                                   "-w", os.path.join(d, "requests.log"), "-o", os.path.join(d, "hist.txt")],
                                  stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 30
        while not tool_attached(iface):
            if self.p.poll() is not None or time.time() > deadline:
                if self.p.poll() is None:
                    self.p.kill()
                    self.p.wait()
                self.log.flush()
                lines = open(os.path.join(d, "tool.log"), errors="replace").read().strip().splitlines()
                raise RuntimeError("tool did not attach" + (f": {lines[-1]}" if lines else ""))
            time.sleep(0.2)

    def stop(self):
        time.sleep(2)  # let the ring buffers drain
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGINT)
        try:
            rc = self.p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.p.kill()
            rc = "killed"
        self.log.close()
        return rc


def parse_tool(d):
    """Counters from the tool's reports, plus the matched-request log."""
    text = open(os.path.join(d, "tool.log"), errors="replace").read()
    out = {}
    fixlat = re.findall(r"\[fixlat\] .*", text)
    if fixlat:
        # inbound/outbound are cumulative; mismatch, dup_ingress and negative reset every report
        for k in ("inbound", "outbound"):
            m = re.search(rf"\b{k}=(\d+)", fixlat[-1])
            out[k] = int(m.group(1)) if m else None
        for k in ("mismatch", "dup_ingress", "negative"):
            out[k] = sum(int(m.group(1)) for line in fixlat for m in [re.search(rf"\b{k}=(\d+)", line)] if m)
    pending = re.findall(r"\[pending\] .*stale_evicted=(\d+)", text)
    out["stale_evicted"] = int(pending[-1]) if pending else 0
    traffic = re.findall(r"\[traffic\] .*", text)
    if traffic:
        m = re.search(r"fragmented: ingress=(\d+) egress=(\d+)", traffic[-1])
        out["fragmented"] = {"ingress": int(m.group(1)), "egress": int(m.group(2))} if m else {"ingress": 0, "egress": 0}
    out["errors"] = re.findall(r"\[ERRORS\] .*", text)
    out["unsupported_kernel_message"] = "requires Linux" in text

    tags, bad_latency = set(), 0
    lines = 0
    try:
        for line in open(os.path.join(d, "requests.log")):
            parts = line.split()
            if len(parts) != 3:
                continue
            lines += 1
            tags.add(parts[2])
            lat = int(parts[1]) - int(parts[0])
            if not 0 < lat < 1_000_000_000:
                bad_latency += 1
    except FileNotFoundError:
        pass
    out.update(matched=lines, unique_tags=len(tags), bad_latency=bad_latency)
    return out


def judge(sc, checks):
    """checks: list of (description, ok). Returns PASS/FAIL, or XFAIL/XPASS for expected failures."""
    failed = [desc for desc, ok in checks if not ok]
    if sc.get("xfail"):
        return ("XPASS" if not failed else "XFAIL"), failed
    return ("FAIL" if failed else "PASS"), failed


def run_server(port, d):
    log = open(os.path.join(d, "server.log"), "w")
    return subprocess.Popen([sys.executable, os.path.join(LOAD, "server.py"), "0.0.0.0", str(port)],
                            stdout=log, stderr=subprocess.STDOUT)


def run_client(host, sc, d, connect_timeout):
    summary = os.path.join(d, "client.json")
    with open(os.path.join(d, "client.log"), "w") as log:
        rc = subprocess.run([sys.executable, os.path.join(LOAD, "client.py"), host, str(sc["port"]),
                             "--count", str(sc["count"]), "--rate", str(sc["rate"]), "--batch", str(sc["batch"]),
                             "--summary", summary, "--connect-timeout", str(connect_timeout)],
                            stdout=log, stderr=subprocess.STDOUT, timeout=scenario_timeout(sc) + connect_timeout).returncode
    try:
        res = json.load(open(summary))
    except (FileNotFoundError, ValueError):
        res = {"sent": 0, "received": 0, "error": "no summary"}
    res["rc"] = rc
    return res


def scenario_timeout(sc):
    return sc["count"] / sc["rate"] + 60


def tool_scenario(args, sc, mode, iface, client_host=None):
    """Runs the tool and server.py for one scenario; with client_host, also the client (loopback)."""
    d = os.path.join(args.out, f"{mode}-{sc['name']}")
    os.makedirs(d, exist_ok=True)
    res = {"mode": mode, "scenario": sc, "iface": iface, "kernel": os.uname().release}
    try:
        tool = Tool(args.tool, iface, sc["port"], d, scenario_timeout(sc) + 120)
    except RuntimeError as e:
        res.update(status="FAIL", failed=[str(e)])
        write_json(os.path.join(d, "result.json"), res)
        return res
    srv = run_server(sc["port"], d)
    client = None
    try:
        if client_host:
            time.sleep(0.5)
            client = run_client(client_host, sc, d, connect_timeout=10)
        srv.wait(timeout=scenario_timeout(sc) + (0 if client_host else args.connect_wait))
    except subprocess.TimeoutExpired:
        srv.kill()
    rc = tool.stop()
    t = parse_tool(d)
    leftovers = tool_leftovers(iface)
    n = sc["count"]
    checks = [
        ("tool exited cleanly", rc == 0),
        ("no [ERRORS] reported", not t["errors"]),
        ("tc hooks removed on exit", not leftovers),
        ("each tag 11 matched once", t["unique_tags"] == t["matched"]),
        ("all latencies positive and < 1 s", t["bad_latency"] == 0),
    ]
    notes = []
    if mode == "serve":
        checks += [(f"inbound == {n}", t.get("inbound") == n), (f"outbound == {n}", t.get("outbound") == n),
                   ("no negative latencies", t.get("negative", 0) == 0),
                   ("every reply matched or counted as mismatch", t["matched"] + t.get("mismatch", 0) == n),
                   ("at least 99% of requests matched", t["matched"] >= 0.99 * n),
                   ("no duplicate request ids", t.get("dup_ingress", 0) == 0)]
        if t.get("mismatch"):
            # Userspace drains the ingress ring buffer, then the egress one. A request whose event lands
            # just after the ingress drain, and whose reply lands before the egress drain, is seen
            # reply-first: the reply counts as a mismatch, the request is later evicted as stale.
            notes.append(f"{t['mismatch']} replies drained before their request (unmatched; "
                         f"stale_evicted={t.get('stale_evicted')})")
    else:
        # Loopback: every packet crosses lo twice (egress, then ingress), so both hooks see every
        # request and every reply. Which events pair up then depends on the order userspace drains
        # the two ring buffers, so the matched count is not deterministic: a smoke test only.
        checks += [(f"inbound == {2 * n}", t.get("inbound") == 2 * n),
                   (f"outbound == {2 * n}", t.get("outbound") == 2 * n),
                   ("some requests matched", t["matched"] > 0)]
    if client is not None:
        checks.append(("client got every reply", client["rc"] == 0 and client["received"] == n))
        res["client"] = client
    res["status"], res["failed"] = judge(sc, checks)
    res.update(tool=t, tool_rc=rc, tc_leftovers=leftovers, notes=notes)
    write_json(os.path.join(d, "result.json"), res)
    return res


def cmd_unsupported(args):
    d = os.path.join(args.out, "unsupported")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "tool.log"), "w") as log:
        rc = subprocess.run([args.tool, "-i", "lo", "-p", "9999", "-d", "1"], stdin=subprocess.DEVNULL,
                            stdout=log, stderr=subprocess.STDOUT, timeout=60).returncode
    t = parse_tool(d)
    leftovers = tool_leftovers("lo")
    checks = [("tool exits with code 1", rc == 1),
              ("prints the 'requires Linux 6.8' message", t["unsupported_kernel_message"]),
              ("nothing attached", not leftovers)]
    status, failed = judge({}, checks)
    res = {"mode": "unsupported", "kernel": os.uname().release, "tool_rc": rc, "status": status, "failed": failed}
    write_json(os.path.join(d, "result.json"), res)
    return [res]


def cmd_loopback(args):
    return [tool_scenario(args, sc, "loopback", "lo", client_host="127.0.0.1") for sc in args.scenarios]


def cmd_serve(args):
    iface = args.iface or default_iface()
    return [tool_scenario(args, sc, "serve", iface) for sc in args.scenarios]


def cmd_drive(args):
    results = []
    for sc in args.scenarios:
        d = os.path.join(args.out, f"drive-{sc['name']}")
        os.makedirs(d, exist_ok=True)
        c = run_client(args.host, sc, d, connect_timeout=args.connect_wait)
        ok = c["rc"] == 0 and c["received"] == sc["count"]
        res = {"mode": "drive", "scenario": sc, "client": c, "status": "PASS" if ok else "FAIL",
               "failed": [] if ok else ["client got every reply"]}
        write_json(os.path.join(d, "result.json"), res)
        results.append(res)
    return results


def load_scenarios(arg):
    if arg.lstrip().startswith("["):
        return json.loads(arg)
    with open(arg) as f:
        return json.load(f)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["unsupported", "loopback", "serve", "drive"])
    ap.add_argument("--tool", help="path to ebpf-fix-latency-tool")
    ap.add_argument("--scenarios", type=load_scenarios, default=[], help="JSON list, or a file holding one")
    ap.add_argument("--out", required=True)
    ap.add_argument("--iface", help="interface to watch in serve mode (default: the default route's)")
    ap.add_argument("--host", help="server address in drive mode")
    ap.add_argument("--connect-wait", type=float, default=300,
                    help="serve/drive: how long one side waits for the other per scenario (default 300 s)")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    results = {"unsupported": cmd_unsupported, "loopback": cmd_loopback,
               "serve": cmd_serve, "drive": cmd_drive}[args.mode](args)
    for r in results:
        name = r.get("scenario", {}).get("name", r["mode"])
        print(f"{r['status']:6s} {r['mode']}-{name}" + (f"  ({'; '.join(r['failed'])})" if r["failed"] else ""))
    sys.exit(1 if any(r["status"] == "FAIL" for r in results) else 0)


if __name__ == "__main__":
    main()
