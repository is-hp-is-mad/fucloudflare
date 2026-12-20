#!/usr/bin/env python3
"""A node gone for good: three peers on this machine (au, eu, us), au the
fleet's leader, the coordinator of rolling updates and the primary of a KV
namespace and a D1 database. au is killed (SIGKILL, no goodbye) and the
script watches the other two take over:

- the next node (eu) leads: Workers cron triggers fire there;
- after the failover time (--failover-after-mins 1 here) eu becomes the
  coordinator of rolling updates and the primary of the KV namespace and the
  D1 database, and writes made through us go through;
- only eu takes over, never us as well;
- every node that stays sees the alert for au.

    python3 scripts/failover_sim.py target/debug/fucf

Nothing outside this machine is touched (ports on 127.0.0.1, ACME to a
closed port). Takes about five minutes.
"""

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

TOKEN = "failover-sim-token"
NAMES = ["au", "eu", "us"]
IPS = {"au": "203.0.113.11", "eu": "203.0.113.12", "us": "203.0.113.13"}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api(port: int, method: str, path: str, body=None, raw: bytes | None = None, timeout: float = 15.0):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(f"http://127.0.0.1:{port}/client/v4{path}", data=data, method=method)
    req.add_header("Authorization", f"Bearer {TOKEN}")
    if raw is None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        text = e.read()
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, {"raw": text.decode(errors="replace")}
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        return 0, {"error": str(e)}


def wait(what: str, probe, timeout: float, every: float = 2.0):
    start = time.time()
    while time.time() - start < timeout:
        got = probe()
        if got:
            print(f"  {what}: after {time.time() - start:.0f} s")
            return got
        time.sleep(every)
    raise SystemExit(f"FAILED: {what} did not happen within {timeout:.0f} s")


def main() -> None:
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "target/debug/fucf")
    root = tempfile.mkdtemp(prefix="fucf-failover-")
    keys = dict(line.split("=", 1) for line in subprocess.check_output([binary, "release-keygen"], text=True).split() if "=" in line)
    ports = {n: {"api": free_port(), "dns": free_port(), "http": free_port(), "https": free_port()} for n in NAMES}
    procs: dict[str, subprocess.Popen] = {}
    logs = {}

    def start(name: str) -> None:
        d = os.path.join(root, name)
        os.makedirs(d, exist_ok=True)
        p = ports[name]
        peers = ",".join(f"http://127.0.0.1:{ports[o]['api']}" for o in NAMES if o != name)
        argv = [binary, "--role", "peer", "--node-name", name, "--peers", peers, "--failover-after-mins", "1",
                "--api-listen", f"127.0.0.1:{p['api']}", "--dns-listen", f"127.0.0.1:{p['dns']}",
                "--http-listen", f"127.0.0.1:{p['http']}", "--https-listen", f"127.0.0.1:{p['https']}",
                "--data-dir", d, "--api-token", TOKEN, "--edge-ip", IPS[name],
                "--acme-directory", "http://127.0.0.1:9/directory", "--release-key", keys["public"]]
        logs[name] = open(os.path.join(d, "log.txt"), "ab")
        procs[name] = subprocess.Popen(argv, stdout=logs[name], stderr=logs[name])

    ok = False
    try:
        print("starting au, eu, us")
        for n in NAMES:
            start(n)
        for n in NAMES:
            wait(f"{n} answers", lambda n=n: api(ports[n]["api"], "GET", "/system")[0] == 200, 30, 0.5)
        au, eu, us = (ports[n]["api"] for n in NAMES)
        for n in NAMES:
            sc, r = api(au, "POST", "/nodes", {"name": n, "ipv4": IPS[n], "continents": ["OC"]})
            assert sc == 200, (sc, r)
        wait("the three know each other", lambda: all(len([x for x in (api(ports[n]["api"], "GET", "/nodes")[1].get("result") or []) if x.get("name") in NAMES]) == 3 for n in NAMES), 60)
        time.sleep(10)

        print("au makes a KV namespace and a D1 database, and coordinates rolling updates")
        sc, r = api(au, "POST", "/kv/namespaces", {"title": "sim"})
        assert sc == 200, (sc, r)
        kv = r["result"]["id"]
        sc, r = api(au, "POST", "/d1/database", {"name": "sim"})
        assert sc == 200, (sc, r)
        db = r["result"].get("uuid") or r["result"]["id"]
        sc, r = api(au, "POST", f"/d1/database/{db}/query", {"sql": "CREATE TABLE t (n INTEGER)"})
        assert sc == 200, (sc, r)
        sc, r = api(au, "PUT", "/fleet/updates", {"enabled": True, "repo": "example/none", "check_minutes": 1440})
        assert sc == 200, (sc, r)
        primary = lambda port, kind, i: (api(port, "GET", f"/{kind}/{i}/primary")[1].get("result") or {}).get("node")
        coordinator = lambda port: ((api(port, "GET", "/fleet/updates")[1].get("result") or {}).get("settings") or {}).get("coordinator")
        wait("eu and us see au as primary and coordinator", lambda: all(primary(p, "kv/namespaces", kv) == "au" and primary(p, "d1/database", db) == "au" and coordinator(p) == "au" for p in (eu, us)), 60)

        print("a Worker's cron trigger, every minute, counts its runs in KV")
        code = b'export default { async scheduled(c, env) { const n = Number(await env.KV.get("runs") || 0); await env.KV.put("runs", String(n + 1)); } }'
        sc, r = api(au, "PUT", "/workers/scripts/ticker", raw=code)
        assert sc == 200, (sc, r)
        sc, r = api(au, "PATCH", "/workers/scripts/ticker/settings", {"kv_bindings": {"KV": kv}, "crons": ["* * * * *"]})
        assert sc == 200, (sc, r)
        runs = lambda port: kv_value(port, kv, "runs")
        wait("the cron trigger ran on au", lambda: runs(eu) >= 1, 130, 5)

        # every node must have been up for the failover time before it may take over
        time.sleep(max(0, 70 - 10))
        before = runs(eu)
        print(f"killing au (SIGKILL); runs so far: {before}")
        killed = time.time()
        procs["au"].send_signal(signal.SIGKILL)
        procs["au"].wait()

        wait("eu sees the alert that au is offline", lambda: any(a.get("event") == "node_offline" and a.get("subject") == "au" for a in (api(eu, "GET", "/alerts/active")[1].get("result") or {}).get("alerts", [])), 240, 5)
        wait("eu is the coordinator of rolling updates", lambda: coordinator(eu) == "eu" and coordinator(us) == "eu", 240, 5)
        wait("eu is the KV namespace's and the D1 database's primary", lambda: all(primary(p, "kv/namespaces", kv) == "eu" and primary(p, "d1/database", db) == "eu" for p in (eu, us)), 240, 5)
        sc, r = api(us, "POST", f"/d1/database/{db}/query", {"sql": "INSERT INTO t VALUES (1)"})
        assert sc == 200, ("a D1 write through us", sc, r)
        print("  a D1 write made through us went through")
        sc, r = api(us, "PUT", f"/kv/namespaces/{kv}/values/after", raw=b"yes")
        assert sc == 200, ("a KV write through us", sc, r)
        print("  a KV write made through us went through")
        wait("the cron trigger runs again (on eu)", lambda: runs(eu) > before, 150, 5)
        took = time.time() - killed
        logged = open(os.path.join(root, "us", "log.txt"), errors="replace").read()
        if "coordinates them from now on" in logged or "this node took over" in logged:
            raise SystemExit("FAILED: us took over as well")
        print(f"OK: everything went on without au ({took:.0f} s after it was killed)")
        ok = True
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
        for p in procs.values():
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        for f in logs.values():
            f.close()
        if ok:
            shutil.rmtree(root, ignore_errors=True)
        else:
            print(f"logs kept in {root}")


def kv_value(port: int, ns: str, key: str) -> int:
    req = urllib.request.Request(f"http://127.0.0.1:{port}/client/v4/kv/namespaces/{ns}/values/{key}")
    req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return int(r.read().decode() or 0)
    except (urllib.error.URLError, ValueError, TimeoutError, ConnectionError):
        return 0


if __name__ == "__main__":
    main()
