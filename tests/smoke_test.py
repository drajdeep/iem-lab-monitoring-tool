#!/usr/bin/env python3
"""
Smoke test for the IEM Lab Monitoring Tool server. Run it before every release:

    python3 tests/smoke_test.py

It starts server.py on a free port, then checks that:
  * every download (dashboard, agent, install / uninstall / hardening scripts for
    Ubuntu, macOS and Windows) answers 200 with real, non-empty content
  * the generated scripts have their values filled in (server address, roll number)
  * the shell scripts pass `bash -n`, when bash is available
  * an agent report is accepted, and a Google search is classified as a violation
Standard library only. Exit code 0 means everything passed.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
failures = []


def check(cond, what):
    print(("  ok    " if cond else "  FAIL  ") + what)
    if not cond:
        failures.append(what)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    work = tempfile.mkdtemp(prefix="labexam-test-")
    for f in ("server.py", "agent.py", "dashboard.html", "logo.png"):
        shutil.copy(os.path.join(ROOT, f), work)          # keep test sessions out of the repo
    port = free_port()
    base = "http://127.0.0.1:%d" % port
    proc = subprocess.Popen([sys.executable, os.path.join(work, "server.py"), "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        for _ in range(50):
            try:
                opener.open(base + "/install.sh", timeout=1).read()
                break
            except Exception:
                time.sleep(0.1)

        print("Routes")
        routes = {
            "/": b"IEM Lab Monitoring Tool", "/logo.png": b"PNG", "/agent.py": b"def main()",
            "/install.sh": b"main \"$@\"", "/uninstall.sh": b"LabExam agent removed", "/harden.sh": b"main \"$@\"",
            "/install.ps1?roll=21CS045": b"Register-ScheduledTask", "/uninstall.ps1": b"Unregister-ScheduledTask",
            "/harden.ps1": b"DisablePrivateBrowsing", "/harden.ps1?mode=undo": b"$Mode = 'undo'",
        }
        bodies = {}
        for path, marker in routes.items():
            try:
                r = opener.open(base + path, timeout=5)
                body = r.read()
                bodies[path] = body
                check(r.status == 200 and len(body) > 100 and marker in body,
                      "%-28s 200, %d bytes, contains %r" % (path, len(body), marker.decode()))
            except Exception as e:
                check(False, "%-28s %s" % (path, e))

        print("Generated values")
        check(("http://127.0.0.1:%d" % port).encode() in bodies.get("/install.sh", b""), "install.sh has the server address")
        check(b"$Roll   = '21CS045'" in bodies.get("/install.ps1?roll=21CS045", b""), "install.ps1 has the roll number")
        bad = opener.open(base + "/install.ps1?roll=%27%3Bcalc%3B%27", timeout=5).read()
        check(b"$Roll   = 'calc'" in bad, "install.ps1 strips unsafe characters from the roll number")

        if shutil.which("bash"):
            print("Shell syntax (bash -n)")
            for path in ("/install.sh", "/uninstall.sh", "/harden.sh"):
                ok = subprocess.run(["bash", "-n"], input=bodies.get(path, b""), stderr=subprocess.PIPE).returncode == 0
                check(ok, path)

        print("Report and classification")
        report = {"id": "smoke-1", "boot": "b1", "hostname": "lab-pc-01", "user": "student", "roll": "21CS045",
                  "os": "Ubuntu 24.04", "local_ip": "192.168.1.57", "browsers": [{"name": "Firefox"}], "events": [
                      {"type": "visit", "url": "https://plantuml.com/", "title": "", "time": time.time(), "browser": "Firefox"},
                      {"type": "visit", "url": "https://www.google.com/search?q=jsp+login", "title": "",
                       "time": time.time(), "browser": "Firefox"}]}
        req = urllib.request.Request(base + "/api/report", json.dumps(report).encode(), {"Content-Type": "application/json"})
        check(json.loads(opener.open(req, timeout=5).read()).get("ok") is True, "report accepted")
        state = json.loads(opener.open(base + "/api/state", timeout=5).read())
        sev = {e.get("url"): e["severity"] for e in state["events"] if e["kind"] == "visit"}
        check(sev.get("https://plantuml.com/") == "ok", "permitted site recorded as allowed")
        check(sev.get("https://www.google.com/search?q=jsp+login") == "violation", "Google search raised a violation")
    finally:
        proc.terminate()
        try:
            err = proc.communicate(timeout=5)[1].decode("utf-8", "replace")
        except Exception:
            err = ""
        check("Traceback" not in err, "server logged no errors" + ("\n" + err if "Traceback" in err else ""))
        shutil.rmtree(work, ignore_errors=True)

    print("\n%s" % ("ALL PASSED" if not failures else "%d FAILED" % len(failures)))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
