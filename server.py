#!/usr/bin/env python3
"""
LabExam - Examination Browser Integrity Monitor
Faculty server: receives reports from student agents, classifies every
visited URL against the allow-list and raises alerts on the dashboard.

    python3 server.py              # listens on port 8080
    python3 server.py --port 9000

Pure Python 3 standard library - nothing to install.
"""
import argparse
import csv
import io
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit, unquote_plus

VERSION = "2.1"
HERE = os.path.dirname(os.path.abspath(__file__))
OFFLINE_AFTER = 15          # seconds without a heartbeat -> machine flagged offline

DEFAULT_ALLOW = [
    "drajdeep.github.io/DiagramLab-IEM/",
    "plantuml.com",
    "planttext.com",
    "his.se/en/about-us/staff/henrik.engstrom/jsp-editor/",
]

# Browser-internal pages (new tab, settings, extensions) are never violations.
INTERNAL_PREFIXES = (
    "about:", "chrome://", "chrome-search://", "chrome-untrusted://", "chrome-extension://",
    "chrome-error://", "moz-extension://", "edge://", "brave://", "vivaldi://", "opera://",
    "resource://", "blob:", "javascript:",
)

DEFAULT_BROWSERS = ["Firefox", "Google Chrome", "Chromium"]   # editable on the dashboard
PY_EMBED_URL = "https://www.python.org/ftp/python/3.13.13/python-3.13.13-embed-amd64.zip"

SEARCH_ENGINES = [  # (host fragment, display name, query params)
    ("google.", "Google", ("q",)), ("bing.com", "Bing", ("q",)),
    ("duckduckgo.com", "DuckDuckGo", ("q",)), ("search.yahoo.com", "Yahoo", ("p",)),
    ("yandex.", "Yandex", ("text",)), ("ecosia.org", "Ecosia", ("q",)),
    ("search.brave.com", "Brave Search", ("q",)), ("startpage.com", "Startpage", ("query", "q")),
    ("baidu.com", "Baidu", ("wd",)), ("youtube.com", "YouTube", ("search_query",)),
]

CATEGORIES = [
    ("AI assistant", ["chatgpt.com", "openai.com", "gemini.google.com", "bard.google.com", "claude.ai",
                      "perplexity.ai", "copilot.microsoft.com", "deepseek.com", "poe.com", "phind.com",
                      "meta.ai", "grok.com", "x.ai", "character.ai", "huggingface.co", "you.com",
                      "blackbox.ai", "chat.mistral.ai", "qwen.ai", "kimi.com"]),
    ("Code / answers", ["stackoverflow.com", "stackexchange.com", "github.com", "gitlab.com",
                        "geeksforgeeks.org", "w3schools.com", "javatpoint.com", "tutorialspoint.com",
                        "programiz.com", "chegg.com", "coursehero.com", "brainly.in", "brainly.com",
                        "quizlet.com", "scribd.com", "studocu.com", "visual-paradigm.com",
                        "lucidchart.com", "draw.io", "app.diagrams.net"]),
    ("Messaging / file sharing", ["whatsapp.com", "telegram.org", "mail.google.com", "outlook.",
                                  "discord.com", "messenger.com", "facebook.com", "instagram.com",
                                  "drive.google.com", "docs.google.com", "dropbox.com", "pastebin.com",
                                  "wetransfer.com", "onedrive.live.com", "slack.com", "teams.microsoft.com"]),
]


# --------------------------------------------------------------------------- classification
def _strip_www(h):
    return h[4:] if h.startswith("www.") else h


def parse_entry(entry):
    e = entry.strip()
    if not e:
        return None
    low = e.lower()
    if "://" in low and not low.startswith(("http://", "https://")):
        return ("prefix", low)                       # e.g. file:///home/exam/
    if "://" in e:
        e = e.split("://", 1)[1]
    host, _, path = e.partition("/")
    host = _strip_www(host.split(":")[0].lower())   # path keeps its case (needed by harden.sh)
    path = "/" + path.strip("/") if path.strip("/") else ""
    return ("host", host, path)


def search_info(host, query):
    for frag, name, params in SEARCH_ENGINES:
        if frag in host:
            qs = parse_qs(query)
            for p in params:
                if qs.get(p):
                    return name, qs[p][0]
            return name, ""
    return None, ""


def category_for(host):
    for cat, hosts in CATEGORIES:
        for h in hosts:
            if host == h or host.endswith("." + h) or (h.endswith(".") and h in host):
                return cat
    return ""


def classify(url, allow):
    """Return dict(status=allowed|internal|blocked, host, engine, query, category)."""
    u = (url or "").strip()
    low = u.lower()
    if low.startswith("view-source:"):
        u, low = u[12:], low[12:]
    if low.startswith(INTERNAL_PREFIXES):
        return {"status": "internal", "host": "", "engine": "", "query": "", "category": ""}
    entries = [p for p in (parse_entry(a) for a in allow) if p]
    for p in entries:
        if p[0] == "prefix" and low.startswith(p[1]):
            return {"status": "allowed", "host": "", "engine": "", "query": "", "category": ""}
    try:
        sp = urlsplit(u)
        host = _strip_www((sp.hostname or "").lower())
        path = sp.path or "/"
    except ValueError:
        host, path, sp = "", "/", None
    if sp is not None and sp.scheme in ("http", "https") and host:
        lpath = path.lower().rstrip("/")
        for p in entries:
            if p[0] != "host":
                continue
            if host == p[1] or host.endswith("." + p[1]):
                ep = p[2].lower()
                if not ep or lpath == ep or lpath.startswith(ep + "/"):
                    return {"status": "allowed", "host": host, "engine": "", "query": "", "category": ""}
    cat = category_for(host)                      # specific services first (gemini.google.com, docs.google.com)
    engine, q = ("", "") if cat else search_info(host, sp.query if sp else "")
    if engine:
        cat = "Web search"
    if not host and sp is not None:
        host = sp.scheme + ":"
    return {"status": "blocked", "host": host, "engine": engine or "", "query": q, "category": cat}


# --------------------------------------------------------------------------- state
class Store:
    def __init__(self, session_dir):
        self.lock = threading.RLock()
        self.machines = {}
        self.events = []
        self.seq = 0
        self.acked = set()
        self.ackv = 0
        self.ended = False
        self.started = time.time()
        self.config = {"allow": list(DEFAULT_ALLOW), "title": "Laboratory Examination",
                       "browsers": list(DEFAULT_BROWSERS)}
        self.cfg_path = os.path.join(HERE, "config.json")
        if os.path.exists(self.cfg_path):
            try:
                with open(self.cfg_path) as f:
                    self.config.update(json.load(f))
            except Exception:
                pass
        os.makedirs(session_dir, exist_ok=True)
        self.log_path = os.path.join(session_dir, time.strftime("session-%Y%m%d-%H%M%S.jsonl"))
        self.log = open(self.log_path, "a", buffering=1)

    def save_config(self):
        with open(self.cfg_path, "w") as f:
            json.dump(self.config, f, indent=2)

    def add_event(self, m, severity, kind, message, **extra):
        self.seq += 1
        ev = {"seq": self.seq, "ts": time.time(), "agent": m["id"], "ip": m["ip"], "local_ip": m.get("local_ip", ""),
              "mac": m.get("mac", ""), "host": m["host"],
              "user": m["user"], "roll": m["roll"], "label": m.get("label", ""),
              "severity": severity, "kind": kind, "message": message}
        ev.update(extra)
        self.events.append(ev)
        if len(self.events) > 50000:
            del self.events[:10000]
        if severity in ("violation", "warning"):
            m["counts"][severity] += 1
        elif severity == "ok":
            m["counts"]["ok"] += 1
        self.log.write(json.dumps(ev) + "\n")
        return ev

    def unacked(self, aid):
        return sum(1 for e in self.events if e["agent"] == aid and e["severity"] in ("violation", "warning")
                   and e["seq"] not in self.acked)


def new_machine(aid, ip):
    return {"id": aid, "ip": ip, "host": "", "user": "", "roll": "", "label": "", "local_ip": "",
            "first_seen": time.time(), "last_seen": time.time(), "online": True, "stopped": False,
            "boot": "", "os": "", "mac": "", "iface": "", "adapters": [], "arch": "", "python": "",
            "agent_started": 0, "lock": {}, "locked": None, "browsers": [], "private": False, "titles": [], "titles_ok": False,
            "profiles": 0, "last_url": "", "last_status": "", "last_title": "", "version": "",
            "counts": {"violation": 0, "warning": 0, "ok": 0}, "_seen_browsers": set(),
            "_private_seen": False, "_issues": set()}


def handle_report(store, p, ip):
    aid = str(p.get("id", ""))[:64] or ip
    now = time.time()
    with store.lock:
        m = store.machines.get(aid)
        is_new = m is None
        if is_new:
            m = store.machines[aid] = new_machine(aid, ip)
        prev_ip, prev_local, prev_mac = m["ip"], m["local_ip"], m["mac"]
        net = p.get("net") if isinstance(p.get("net"), dict) else {}
        if net:
            m["mac"] = str(net.get("mac", ""))[:17]
            m["iface"] = str(net.get("iface", ""))[:60]
            m["adapters"] = [{"iface": str(a.get("iface", ""))[:60], "ip": str(a.get("ip", ""))[:45],
                              "mac": str(a.get("mac", ""))[:17]}
                             for a in (net.get("adapters") or [])[:12] if isinstance(a, dict)]
        m["arch"] = str(p.get("arch", m["arch"]))[:20]
        m["python"] = str(p.get("python", m["python"]))[:12]
        try:
            m["agent_started"] = float(p.get("agent_started") or m["agent_started"])
        except (TypeError, ValueError):
            pass
        m.update({"ip": ip, "host": str(p.get("hostname", ""))[:80], "user": str(p.get("user", ""))[:40],
                  "local_ip": str(p.get("local_ip") or net.get("local_ip", ""))[:45], "version": str(p.get("version", ""))[:10],
                  "os": str(p.get("os", ""))[:60],
                  "profiles": int(p.get("profiles", 0) or 0)})
        if p.get("roll"):
            m["roll"] = str(p["roll"])[:40]
        if is_new:
            store.add_event(m, "info", "system", "Agent registered - monitoring started")
            if m["profiles"] == 0:
                store.add_event(m, "info", "system", "No browser profile found yet (browser not opened so far)")
        else:
            if prev_ip != ip:
                store.add_event(m, "warning", "network", "Public IP changed from %s to %s" % (prev_ip, ip))
            if prev_local and m["local_ip"] and prev_local != m["local_ip"]:
                store.add_event(m, "warning", "network", "Local IP changed from %s to %s - the machine moved to "
                                "another network or adapter (e.g. Wi-Fi / phone hotspot)" % (prev_local, m["local_ip"]))
            if prev_mac and m["mac"] and prev_mac != m["mac"]:
                store.add_event(m, "warning", "network", "Network adapter changed (MAC %s -> %s)" % (prev_mac, m["mac"]))
            if p.get("boot") and m["boot"] and p.get("boot") != m["boot"]:
                store.add_event(m, "warning", "tamper",
                                "Agent was restarted (process killed or machine rebooted)")
            if not m["online"] and not m["stopped"]:
                store.add_event(m, "info", "system", "Agent reconnected after %ds silence" % (now - m["last_seen"]))
        m["boot"] = p.get("boot") or m["boot"]
        m["online"] = True
        m["last_seen"] = now
        if store.ended:
            m["stopped"] = True

        if "browsers" not in p:          # final "stopping" message carries no state
            browsers = None
        else:
            browsers = p.get("browsers") or []
        if browsers is not None:
            update_browsers(store, m, browsers, p.get("titles"))
        if isinstance(p.get("issues"), list):
            issues = set(str(i)[:40] for i in p["issues"][:10])
            if "safari_no_access" in issues - m["_issues"]:
                store.add_event(m, "info", "system", "Safari history is not readable on this Mac (grant Full Disk "
                                "Access to the agent's Python to monitor Safari; opening Safari is still flagged)")
            m["_issues"] = issues
        if isinstance(p.get("lock"), dict):
            update_lock(store, m, p["lock"])
        for ev in (p.get("events") or [])[:1000]:
            handle_event(store, m, ev)
        resp = {"ok": True, "interval": 3}
        if store.ended:
            resp["cmd"] = "stop"
        return resp


def update_browsers(store, m, browsers, titles):
    names = set(str(b.get("name", ""))[:40] for b in browsers)
    for n in sorted(names - m["_seen_browsers"]):
        if n in store.config.get("browsers", DEFAULT_BROWSERS):
            store.add_event(m, "info", "browser", "Browser opened: %s" % n, browser=n)
        else:
            store.add_event(m, "warning", "browser", "Unapproved browser opened: %s" % n, browser=n)
    m["_seen_browsers"] = names
    m["browsers"] = sorted(names)

    m["titles_ok"] = titles is not None
    m["titles"] = [str(t.get("title", ""))[:200] for t in (titles or [])][:12]
    priv_by_flag = [b.get("name") for b in browsers if b.get("private")]
    priv_by_title = [t for t in m["titles"]
                     if any(w in t.lower() for w in ("private browsing", "incognito", "inprivate"))]
    private = bool(priv_by_flag or priv_by_title)
    if private and not m["_private_seen"]:
        what = (priv_by_flag[0] if priv_by_flag else "browser")
        store.add_event(m, "warning", "private",
                        "Private / Incognito window opened in %s (history is not recorded there)" % what)
    m["_private_seen"] = private
    m["private"] = private


def update_lock(store, m, lock):
    lock = {str(k)[:40]: bool(v) for k, v in list(lock.items())[:10]}
    locked = bool(lock) and all(lock.values())
    if m["locked"] is None:
        if not locked:
            open_ = ", ".join(k for k, v in lock.items() if not v) or "browsers"
            store.add_event(m, "info", "system", "Hardening not applied - private browsing is available in %s" % open_)
    elif m["locked"] and not locked:
        store.add_event(m, "warning", "tamper", "Hardening was removed on this machine - private browsing re-enabled")
    elif not m["locked"] and locked:
        store.add_event(m, "info", "system", "Hardening applied - private browsing locked")
    m["lock"], m["locked"] = lock, locked


def handle_event(store, m, ev):
    t = ev.get("type")
    if t == "visit":
        url = str(ev.get("url", ""))[:2000]
        c = classify(url, store.config["allow"])
        if c["status"] == "internal":
            return
        title = str(ev.get("title", ""))[:300]
        br = str(ev.get("browser", ""))[:40]
        m["last_url"], m["last_status"], m["last_title"] = url, c["status"], title
        if c["status"] == "allowed":
            store.add_event(m, "ok", "visit", "Allowed site", url=url, title=title, browser=br,
                            vtime=ev.get("time"))
        else:
            if c["engine"]:
                msg = ("Searched on %s: “%s”" % (c["engine"], c["query"])) if c["query"] \
                    else "Opened search engine: %s" % c["engine"]
            else:
                msg = "Unauthorised site: %s" % (c["host"] or url[:60])
            store.add_event(m, "violation", "visit", msg, url=url, title=title, browser=br,
                            category=c["category"], query=c["query"], vtime=ev.get("time"))
    elif t == "history_cleared":
        store.add_event(m, "warning", "tamper", "Browser history was deleted (%s)" % ev.get("browser", ""),
                        browser=ev.get("browser", ""))
    elif t == "stopping":
        if not store.ended:
            store.add_event(m, "warning", "tamper", "Agent was stopped on the student machine")
        m["online"] = False
    elif t == "note":
        store.add_event(m, "info", "system", str(ev.get("text", ""))[:200])


def watchdog(store):
    while True:
        time.sleep(2)
        now = time.time()
        with store.lock:
            for m in store.machines.values():
                if m["online"] and not m["stopped"] and now - m["last_seen"] > OFFLINE_AFTER:
                    m["online"] = False
                    store.add_event(m, "warning", "offline",
                                    "Agent stopped reporting - machine off, network unplugged or agent killed")


def unacked_counts(store):
    """One pass over the events: {agent_id: number of unacknowledged violations + warnings}."""
    out = {}
    for e in store.events:
        if e["severity"] in ("violation", "warning") and e["seq"] not in store.acked:
            out[e["agent"]] = out.get(e["agent"], 0) + 1
    return out


def public_machine(store, m, unacked=None):
    d = {k: v for k, v in m.items() if not k.startswith("_")}
    d["unacked"] = (unacked or {}).get(m["id"], 0) if unacked is not None else store.unacked(m["id"])
    d["counts"] = dict(m["counts"])
    return d


# --------------------------------------------------------------------------- scripts served to students
INSTALL_SH = r'''#!/usr/bin/env bash
# LabExam agent installer for Ubuntu / Linux and macOS (no admin rights needed).
#   Ubuntu: wget -qO- http://SERVER/install.sh | bash -s -- ROLLNO
#   macOS : curl -fsSL http://SERVER/install.sh | bash -s -- ROLLNO
# (bash 3.2 compatible - macOS ships bash 3.2)
main() {
  SERVER="__SERVER__"
  ROLL="${1:-}"
  DIR="$HOME/.labexam"
  OS="$(uname -s)"
  mkdir -p "$DIR"

  # download from the faculty server (never through a proxy - it is on the LAN)
  langet() {
    if command -v curl >/dev/null 2>&1; then curl -fsSL --noproxy '*' "$1" -o "$2"
    elif command -v wget >/dev/null 2>&1; then wget -q --no-proxy -O "$2" "$1"
    else python3 -c "import urllib.request as u,sys; open(sys.argv[2],'wb').write(u.build_opener(u.ProxyHandler({})).open(sys.argv[1]).read())" "$1" "$2"; fi
  }

  # 1. Python
  PY=""
  if [ "$OS" = "Darwin" ]; then
    ARCH="$(uname -m)"; [ "$ARCH" = "arm64" ] && ARCH="aarch64"
    for c in /opt/homebrew/bin/python3 /usr/local/bin/python3 \
             "$DIR/python/bin/python3" "$DIR"/py/cpython-3*/bin/python3; do
      if [ -x "$c" ] && "$c" -c "import sqlite3" >/dev/null 2>&1; then PY="$c"; break; fi
    done
    # Apple's /usr/bin/python3 only works when the Command Line Tools are installed
    # (otherwise it opens an install dialog), so check first
    if [ -z "$PY" ] && xcode-select -p >/dev/null 2>&1 && /usr/bin/python3 -c "import sqlite3" >/dev/null 2>&1; then
      PY=/usr/bin/python3
    fi
    if [ -z "$PY" ]; then
      echo "Setting up a private Python for the agent (one time)..."
      if langet "$SERVER/python-mac-$ARCH.tar.gz" "$DIR/py.tgz" 2>/dev/null; then
        tar -xzf "$DIR/py.tgz" -C "$DIR" && rm -f "$DIR/py.tgz"      # python-build-standalone: python/bin/python3
        PY="$DIR/python/bin/python3"
      else
        rm -f "$DIR/py.tgz"
        curl -fsSL "https://github.com/astral-sh/uv/releases/latest/download/uv-$ARCH-apple-darwin.tar.gz" -o "$DIR/uv.tgz" \
          && tar -xzf "$DIR/uv.tgz" -C "$DIR" && rm -f "$DIR/uv.tgz" \
          && UV_PYTHON_INSTALL_DIR="$DIR/py" UV_NO_CONFIG=1 "$DIR/uv-$ARCH-apple-darwin/uv" python install 3.13 >/dev/null 2>&1 \
          && PY="$(UV_PYTHON_INSTALL_DIR="$DIR/py" UV_NO_CONFIG=1 "$DIR/uv-$ARCH-apple-darwin/uv" python find --managed-python 3.13 2>/dev/null)"
        rm -rf "$DIR/uv-$ARCH-apple-darwin"
      fi
    fi
    if [ -z "$PY" ] || ! "$PY" -c "import sqlite3" >/dev/null 2>&1; then
      echo "Could not set up Python. Ask the faculty to provide python-mac-$ARCH.tar.gz"; exit 1
    fi
  else
    command -v python3 >/dev/null 2>&1 || { echo "python3 is required"; exit 1; }
    PY="$(command -v python3)"
  fi

  # 2. agent + settings
  langet "$SERVER/agent.py" "$DIR/agent.py" || { echo "Cannot reach faculty server at $SERVER"; exit 1; }
  printf '%s\n' "$SERVER" > "$DIR/server"
  [ -n "$ROLL" ] && printf '%s\n' "$ROLL" > "$DIR/roll"
  pkill -f "$DIR/agent.py" >/dev/null 2>&1 || true

  # 3. hardening (lock private browsing) - applied automatically only if admin rights are available
  if [ "$(id -u)" -eq 0 ]; then SUDO=""; elif sudo -n true 2>/dev/null; then SUDO="sudo -n"; else SUDO="-"; fi
  if [ "$SUDO" != "-" ] && langet "$SERVER/harden.sh" "$DIR/harden.sh" && $SUDO bash "$DIR/harden.sh" >/dev/null 2>&1; then
    echo "Private browsing: LOCKED"
  else
    echo "Private browsing: not locked on this machine (lab admin: run the hardening command once)"
  fi
  rm -f "$DIR/harden.sh"

  # 4. keep it running in the background
  if [ "$OS" = "Darwin" ]; then
    LA="$HOME/Library/LaunchAgents"; PL="$LA/in.iem.labexam.plist"
    mkdir -p "$LA"
    cat > "$PL" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>in.iem.labexam</string>
  <key>ProgramArguments</key><array><string>$PY</string><string>$DIR/agent.py</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>/dev/null</string>
  <key>StandardErrorPath</key><string>/dev/null</string>
</dict></plist>
EOF
    launchctl bootout "gui/$(id -u)/in.iem.labexam" >/dev/null 2>&1 || true
    launchctl bootstrap "gui/$(id -u)" "$PL" >/dev/null 2>&1 || launchctl load -w "$PL" >/dev/null 2>&1
    if [ -f "$HOME/Library/Safari/History.db" ] && ! head -c 1 "$HOME/Library/Safari/History.db" >/dev/null 2>&1; then
      REAL="$("$PY" -c 'import os,sys; print(os.path.realpath(sys.executable))')"
      echo "Note: to monitor Safari, the lab admin grants Full Disk Access (once) to:"
      echo "      $REAL"
    fi
  elif command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
    systemctl --user import-environment DISPLAY XAUTHORITY WAYLAND_DISPLAY >/dev/null 2>&1 || true
    mkdir -p "$HOME/.config/systemd/user"
    cat > "$HOME/.config/systemd/user/labexam.service" <<EOF
[Unit]
Description=Lab examination monitor
[Service]
ExecStart=$PY $DIR/agent.py
Restart=always
RestartSec=2
[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable labexam.service >/dev/null 2>&1
    systemctl --user restart labexam.service
  else
    nohup setsid "$PY" "$DIR/agent.py" >/dev/null 2>&1 < /dev/null &
  fi
  sleep 1
  echo "LabExam agent is running. You may close this terminal now."
}
main "$@"
'''

UNINSTALL_SH = r'''#!/usr/bin/env bash
# Removes the LabExam agent (Ubuntu / Linux and macOS).
main() {
  if [ "$(uname -s)" = "Darwin" ]; then
    launchctl bootout "gui/$(id -u)/in.iem.labexam" >/dev/null 2>&1 || \
      launchctl unload "$HOME/Library/LaunchAgents/in.iem.labexam.plist" >/dev/null 2>&1 || true
    rm -f "$HOME/Library/LaunchAgents/in.iem.labexam.plist"
  else
    systemctl --user disable --now labexam.service >/dev/null 2>&1 || true
    rm -f "$HOME/.config/systemd/user/labexam.service"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  pkill -f "$HOME/.labexam/agent.py" >/dev/null 2>&1 || true
  rm -rf "$HOME/.labexam"
  echo "LabExam agent removed."
}
main "$@"
'''


HARDEN_SH = r'''#!/usr/bin/env bash
# LabExam hardening for Ubuntu / Linux and macOS - lab admin runs it ONCE per machine (needs sudo).
#   Ubuntu: wget -qO- http://SERVER/harden.sh | sudo bash          (add  -s -- --undo  to reverse)
#   macOS : curl -fsSL http://SERVER/harden.sh | sudo bash          (add  -s -- --undo  to reverse)
# Disables Private / Incognito / Guest windows and history deletion in Firefox, Chrome, Chromium and Edge,
# so every page a student opens is recorded and reported. Websites are NOT blocked.
mac() {
  MP="/Library/Managed Preferences"
  CH="$MP/com.google.Chrome"; ED="$MP/com.microsoft.Edge"; FF="$MP/org.mozilla.firefox"
  if [ "$1" = "--undo" ]; then
    for k in IncognitoModeAvailability BrowserGuestModeEnabled BrowserAddPersonEnabled AllowDeletingBrowserHistory; do
      defaults delete "$CH" "$k" >/dev/null 2>&1; done
    for k in InPrivateModeAvailability BrowserGuestModeEnabled BrowserAddPersonEnabled AllowDeletingBrowserHistory; do
      defaults delete "$ED" "$k" >/dev/null 2>&1; done
    for k in DisablePrivateBrowsing DisableForgetButton; do defaults delete "$FF" "$k" >/dev/null 2>&1; done
    killall cfprefsd >/dev/null 2>&1
    echo "Hardening removed. Quit and reopen the browsers."; return 0
  fi
  mkdir -p "$MP"
  defaults write "$CH" IncognitoModeAvailability -int 1
  defaults write "$ED" InPrivateModeAvailability -int 1
  for d in "$CH" "$ED"; do
    defaults write "$d" BrowserGuestModeEnabled -bool false
    defaults write "$d" BrowserAddPersonEnabled -bool false
    defaults write "$d" AllowDeletingBrowserHistory -bool false
  done
  defaults write "$FF" EnterprisePoliciesEnabled -bool true
  defaults write "$FF" DisablePrivateBrowsing -bool true
  defaults write "$FF" DisableForgetButton -bool true
  chmod 644 "$CH.plist" "$ED.plist" "$FF.plist" 2>/dev/null
  killall cfprefsd >/dev/null 2>&1
  echo "Hardening applied: private browsing locked in Chrome, Edge and Firefox (no websites blocked)."
  echo "Quit and reopen the browsers. Note: Safari Private Browsing cannot be switched off without MDM;"
  echo "Safari is not an approved browser by default, so opening it raises a warning."
}
main() {
  [ "$(id -u)" -eq 0 ] || { echo "Please run with sudo."; exit 1; }
  if [ "$(uname -s)" = "Darwin" ]; then mac "$1"; return; fi
  FF_DIRS="/etc/firefox/policies /usr/lib/firefox/distribution /usr/lib/firefox-esr/distribution"
  CR_DIRS="/etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/chromium-browser/policies/managed"
  if [ "$1" = "--undo" ]; then
    for d in $FF_DIRS; do rm -f "$d/policies.json"; done
    for d in $CR_DIRS; do rm -f "$d/labexam.json"; done
    echo "Hardening removed. Restart the browsers."; return 0
  fi
  for d in $FF_DIRS; do
    mkdir -p "$d"
    cat > "$d/policies.json" <<EOF
{"policies": {"DisablePrivateBrowsing": true, "DisableForgetButton": true, "DisableProfileRefresh": true}}
EOF
  done
  for d in $CR_DIRS; do
    mkdir -p "$d"
    cat > "$d/labexam.json" <<EOF
{"IncognitoModeAvailability": 1, "BrowserGuestModeEnabled": false, "BrowserAddPersonEnabled": false,
 "AllowDeletingBrowserHistory": false, "SavingBrowserHistoryDisabled": false}
EOF
  done
  echo "Hardening applied: private browsing locked (no websites blocked). Restart Firefox / Chrome."
}
main "$@"
'''


INSTALL_PS1 = r"""# LabExam agent installer for Windows (no administrator rights needed; if run as Administrator it
# also applies hardening). Usage, in PowerShell:
#   irm "http://SERVER/install.ps1?roll=ROLLNO" | iex
& {
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch {}
$Server = '__SERVER__'
$Roll   = '__ROLL__'
$Dir    = Join-Path $env:LOCALAPPDATA 'labexam'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null

# stop a previous copy
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
  Where-Object { $_.CommandLine -like '*labexam*agent.py*' } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

# 1. Python: use an installed Python if present, otherwise a private copy inside the labexam folder
$Pyw = $null
if (Get-Command py.exe -ErrorAction SilentlyContinue) {
  try {
    $exe = & py.exe -3 -c "import sys;print(sys.executable)" | Select-Object -First 1
    if ($exe) { $c = Join-Path (Split-Path $exe) 'pythonw.exe'; if (Test-Path $c) { $Pyw = $c } }
  } catch {}
}
if (-not $Pyw) {
  foreach ($cmd in @(Get-Command python.exe -All -ErrorAction SilentlyContinue)) {
    if ($cmd.Source -notlike '*WindowsApps*') {
      $c = Join-Path (Split-Path $cmd.Source) 'pythonw.exe'
      if (Test-Path $c) { $Pyw = $c; break }
    }
  }
}
if (-not $Pyw) {
  $Emb = Join-Path $Dir 'python'
  $Pyw = Join-Path $Emb 'pythonw.exe'
  if (-not (Test-Path $Pyw)) {
    Write-Host 'Downloading Python runtime (one time, about 11 MB)...'
    $zip = Join-Path $env:TEMP 'labexam-python.zip'
    $ok = $false
    foreach ($u in @("$Server/python-embed.zip", '__PYURL__')) {
      try { Invoke-WebRequest -Uri $u -OutFile $zip -UseBasicParsing; $ok = $true; break } catch {}
    }
    if (-not $ok) { throw 'Could not download Python. Ask the faculty to put python-embed.zip in the LabExam folder.' }
    Expand-Archive -Path $zip -DestinationPath $Emb -Force
    Remove-Item $zip -Force -ErrorAction SilentlyContinue
  }
}

# 2. agent + settings
$Agent = Join-Path $Dir 'agent.py'
Invoke-WebRequest -Uri "$Server/agent.py" -OutFile $Agent -UseBasicParsing
Set-Content -Path (Join-Path $Dir 'server') -Value $Server -Encoding ASCII
if ($Roll) { Set-Content -Path (Join-Path $Dir 'roll') -Value $Roll -Encoding UTF8 }
$Arg = '"' + $Agent + '"'

# 3. start at every logon
Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'LabExam' -Value ('"' + $Pyw + '" ' + $Arg)

# 4. watchdog: relaunches the agent within a minute if it is killed
try {
  $act = New-ScheduledTaskAction -Execute $Pyw -Argument $Arg -WorkingDirectory $Dir
  $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Hours 12)
  $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
  Register-ScheduledTask -TaskName 'LabExam' -Action $act -Trigger $trg -Settings $set -Force | Out-Null
} catch {}

# 5. hardening (lock private browsing) - applied automatically only when PowerShell runs as Administrator
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if ($me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  try { Invoke-Expression ((Invoke-WebRequest -Uri "$Server/harden.ps1" -UseBasicParsing).Content) } catch {}
} else {
  Write-Host 'Private browsing: not locked on this PC (lab admin: run the hardening command once as Administrator)' -ForegroundColor Yellow
}
Write-Host 'LabExam agent is running. You may close this window now.' -ForegroundColor Green
# 6. start now
Start-Process -FilePath $Pyw -ArgumentList $Arg -WorkingDirectory $Dir
Start-Sleep -Seconds 2
Write-Host ''

}
"""

UNINSTALL_PS1 = r"""& {
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
  Where-Object { $_.CommandLine -like '*labexam*agent.py*' } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'LabExam' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'LabExam' -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1
Remove-Item -Recurse -Force (Join-Path $env:LOCALAPPDATA 'labexam') -ErrorAction SilentlyContinue
Write-Host 'LabExam agent removed.' -ForegroundColor Green
}
"""

HARDEN_PS1 = r"""# LabExam hardening for Windows - lab admin runs it ONCE per machine in PowerShell **as Administrator**.
#   irm http://SERVER/harden.ps1 | iex              -> lock private browsing
#   irm "http://SERVER/harden.ps1?mode=undo" | iex   -> back to normal after the exam
# Disables Private / Incognito / InPrivate / Guest windows and history deletion in Firefox, Chrome and Edge,
# so every page a student opens is recorded and reported. Websites are NOT blocked.
& {
$Mode = '__MODE__'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host 'Please run PowerShell as Administrator.' -ForegroundColor Red; return
}
$Chromes = @{ 'HKLM:\SOFTWARE\Policies\Google\Chrome' = 'IncognitoModeAvailability';
              'HKLM:\SOFTWARE\Policies\Chromium'      = 'IncognitoModeAvailability';
              'HKLM:\SOFTWARE\Policies\Microsoft\Edge' = 'InPrivateModeAvailability' }
$FF = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
$Names = 'IncognitoModeAvailability','InPrivateModeAvailability','BrowserGuestModeEnabled','BrowserAddPersonEnabled','AllowDeletingBrowserHistory'
function Set-Dw($k, $n, $v) { New-ItemProperty -Path $k -Name $n -Value $v -PropertyType DWord -Force | Out-Null }
foreach ($k in $Chromes.Keys) {
  foreach ($n in $Names) { Remove-ItemProperty -Path $k -Name $n -ErrorAction SilentlyContinue }
  Remove-Item "$k\URLBlocklist", "$k\URLAllowlist" -Recurse -Force -ErrorAction SilentlyContinue
}
foreach ($n in 'DisablePrivateBrowsing','DisableForgetButton') { Remove-ItemProperty -Path $FF -Name $n -ErrorAction SilentlyContinue }
Remove-Item "$FF\WebsiteFilter" -Recurse -Force -ErrorAction SilentlyContinue
if ($Mode -eq 'undo') { Write-Host 'Hardening removed. Restart the browsers.' -ForegroundColor Green; return }
foreach ($k in $Chromes.Keys) {
  New-Item -Path $k -Force | Out-Null
  Set-Dw $k $Chromes[$k] 1
  Set-Dw $k 'BrowserGuestModeEnabled' 0
  Set-Dw $k 'BrowserAddPersonEnabled' 0
  Set-Dw $k 'AllowDeletingBrowserHistory' 0
}
New-Item -Path $FF -Force | Out-Null
Set-Dw $FF 'DisablePrivateBrowsing' 1
Set-Dw $FF 'DisableForgetButton' 1
Write-Host 'Hardening applied: private browsing locked (no websites blocked). Restart Firefox / Chrome / Edge.' -ForegroundColor Green
}
"""


def build_harden_ps1(mode):
    return HARDEN_PS1.replace("__MODE__", "undo" if mode == "undo" else "lock")


def build_harden():
    return HARDEN_SH


# --------------------------------------------------------------------------- HTTP
class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(store, token, trust_proxy=False):
    class H(BaseHTTPRequestHandler):
        server_version = "LabExam/" + VERSION

        def log_message(self, *a):
            pass

        def peer_ip(self):
            ip = self.client_address[0]
            return ip[7:] if ip.startswith("::ffff:") else ip

        def proxied(self):
            return any(self.headers.get(h) for h in ("X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP"))

        def client_ip(self):
            ip = self.peer_ip()
            if trust_proxy and ip in ("127.0.0.1", "::1") and self.proxied():
                fwd = (self.headers.get("CF-Connecting-IP") or self.headers.get("X-Real-IP") or
                       (self.headers.get("X-Forwarded-For") or "").split(",")[0]).strip()
                if fwd:
                    return fwd[:45]
            return ip

        def is_admin(self):
            # a request relayed by a reverse proxy also arrives from localhost - never trust it for that
            if self.peer_ip() in ("127.0.0.1", "::1") and not self.proxied():
                return True
            q = parse_qs(urlsplit(self.path).query)
            if q.get("key", [""])[0] == token:
                return True
            return ("labexam_key=" + token) in (self.headers.get("Cookie") or "")

        def send(self, code, body, ctype="application/json", extra=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body)
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > 4 * 1024 * 1024:
                raise ValueError("too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def server_base(self):
            host = self.headers.get("Host") or "%s:%d" % (lan_ip(), self.server.server_port)
            scheme = "http"
            if trust_proxy and self.proxied() and (self.headers.get("X-Forwarded-Proto") or "").lower() == "https":
                scheme = "https"
            return scheme + "://" + host

        # ---------------- GET
        def do_GET(self):
            sp = urlsplit(self.path)
            path, q = sp.path, parse_qs(sp.query)
            if path == "/agent.py":
                with open(os.path.join(HERE, "agent.py"), "rb") as f:
                    return self.send(200, f.read(), "text/x-python")
            if path == "/logo.png":
                with open(os.path.join(HERE, "logo.png"), "rb") as f:
                    return self.send(200, f.read(), "image/png")
            if path == "/install.sh":
                return self.send(200, INSTALL_SH.replace("__SERVER__", self.server_base()), "text/plain")
            if path == "/install.ps1":
                roll = re.sub(r"[^A-Za-z0-9_.@/-]", "", q.get("roll", [""])[0])[:40]
                if roll.upper() == "ROLLNO":
                    roll = ""
                body = INSTALL_PS1.replace("__SERVER__", self.server_base()).replace("__ROLL__", roll) \
                                  .replace("__PYURL__", PY_EMBED_URL)
                return self.send(200, body, "text/plain; charset=utf-8")
            if path == "/uninstall.ps1":
                return self.send(200, UNINSTALL_PS1, "text/plain; charset=utf-8")
            if path == "/harden.ps1":
                with store.lock:
                    return self.send(200, build_harden_ps1(q.get("mode", [""])[0]), "text/plain; charset=utf-8")
            if path in ("/python-mac-aarch64.tar.gz", "/python-mac-x86_64.tar.gz"):
                fp = os.path.join(HERE, path.lstrip("/"))
                if not os.path.exists(fp):
                    return self.send(404, {"error": "not provided"})
                with open(fp, "rb") as f:
                    return self.send(200, f.read(), "application/gzip")
            if path == "/python-embed.zip":
                zp = os.path.join(HERE, "python-embed.zip")
                if not os.path.exists(zp):
                    return self.send(404, {"error": "not provided"})
                with open(zp, "rb") as f:
                    return self.send(200, f.read(), "application/zip")
            if path == "/uninstall.sh":
                return self.send(200, UNINSTALL_SH, "text/plain")
            if path == "/harden.sh":
                return self.send(200, build_harden(), "text/plain")
            if not self.is_admin():
                return self.send(403, "<h3 style='font-family:Georgia'>IEM Lab Monitoring Tool: faculty access only.</h3>",
                                 "text/html")
            if path in ("/", "/index.html"):
                with open(os.path.join(HERE, "dashboard.html"), "rb") as f:
                    extra = {"Set-Cookie": "labexam_key=%s; Path=/; SameSite=Strict; HttpOnly" % token}
                    return self.send(200, f.read(), "text/html; charset=utf-8", extra)
            if path == "/api/state":
                since = int(q.get("since", ["0"])[0] or 0)
                ackv = int(q.get("ackv", ["-1"])[0] or -1)
                with store.lock:
                    evs = [e for e in store.events if e["seq"] > since] if since else store.events[-1500:]
                    ua = unacked_counts(store)
                    out = {
                        "server": {"ip": lan_ip(), "port": self.server.server_port, "version": VERSION,
                                   "started": store.started, "ended": store.ended, "now": time.time(),
                                   "log": os.path.relpath(store.log_path, HERE), "key": token},
                        "config": store.config,
                        "machines": [public_machine(store, m, ua) for m in store.machines.values()],
                        "events": evs, "seq": store.seq, "ackv": store.ackv,
                    }
                    if ackv != store.ackv:
                        out["acked"] = sorted(store.acked)
                return self.send(200, out)
            if path == "/api/events":
                aid = q.get("agent", [""])[0]
                with store.lock:
                    return self.send(200, [e for e in store.events if e["agent"] == aid])
            if path == "/api/export.csv":
                buf = io.StringIO()
                cols = ["seq", "time", "ip", "local_ip", "mac", "roll", "label", "host", "user", "severity", "kind", "message",
                        "browser", "category", "url", "title"]
                w = csv.writer(buf)
                w.writerow(["public_ip" if c == "ip" else c for c in cols])
                with store.lock:
                    for e in store.events:
                        row = dict(e, time=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])))
                        w.writerow([row.get(c, "") for c in cols])
                name = time.strftime("labexam-%Y%m%d-%H%M.csv")
                return self.send(200, buf.getvalue(), "text/csv",
                                 {"Content-Disposition": "attachment; filename=" + name})
            return self.send(404, {"error": "not found"})

        # ---------------- POST
        def do_POST(self):
            path = urlsplit(self.path).path
            try:
                data = self.body()
            except Exception:
                return self.send(400, {"error": "bad request"})
            if path == "/api/report":
                return self.send(200, handle_report(store, data, self.client_ip()))
            if not self.is_admin():
                return self.send(403, {"error": "forbidden"})
            with store.lock:
                if path == "/api/ack":
                    if data.get("agent"):
                        for e in store.events:
                            if e["agent"] == data["agent"] and e["severity"] in ("violation", "warning"):
                                store.acked.add(e["seq"])
                    elif data.get("all"):
                        store.acked.update(e["seq"] for e in store.events
                                           if e["severity"] in ("violation", "warning"))
                    else:
                        store.acked.update(int(s) for s in data.get("seqs", []))
                    store.ackv += 1
                    return self.send(200, {"ok": True})
                if path == "/api/label":
                    m = store.machines.get(data.get("agent"))
                    if m:
                        m["label"] = str(data.get("label", ""))[:60]
                    return self.send(200, {"ok": bool(m)})
                if path == "/api/forget":
                    store.machines.pop(data.get("agent"), None)
                    return self.send(200, {"ok": True})
                if path == "/api/config":
                    if isinstance(data.get("allow"), list):
                        store.config["allow"] = [str(a).strip() for a in data["allow"] if str(a).strip()][:200]
                    if isinstance(data.get("browsers"), list):
                        store.config["browsers"] = [str(b).strip() for b in data["browsers"] if str(b).strip()][:40]
                    if "title" in data:
                        store.config["title"] = str(data["title"])[:120]
                    store.save_config()
                    return self.send(200, {"ok": True, "config": store.config})
                if path == "/api/end":
                    store.ended = bool(data.get("ended", True))
                    if not store.ended:
                        for m in store.machines.values():
                            m["stopped"] = False
                    return self.send(200, {"ok": True})
            return self.send(404, {"error": "not found"})

    return H


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def main():
    ap = argparse.ArgumentParser(description="LabExam faculty server")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--trust-proxy", action="store_true",
                    help="running behind a reverse proxy (nginx, Caddy, Cloudflare Tunnel) on this machine: "
                         "take the student's IP and http/https from the proxy headers")
    a = ap.parse_args()
    store = Store(os.path.join(HERE, "sessions"))
    token = secrets.token_urlsafe(8)
    threading.Thread(target=watchdog, args=(store,), daemon=True).start()
    httpd = Server((a.bind, a.port), make_handler(store, token, a.trust_proxy))
    ip = lan_ip()
    line = "=" * 66
    print(line)
    print("  IEM Lab Monitoring Tool (LabExam %s)" % VERSION)
    print(line)
    print("  Dashboard (this machine) : http://localhost:%d/" % a.port)
    print("  Dashboard (other machine): http://%s:%d/?key=%s" % (ip, a.port, token))
    print()
    print("  Students run ONE command (replace ROLLNO):")
    print("    Ubuntu  (Terminal)  : wget -qO- http://%s:%d/install.sh | bash -s -- ROLLNO" % (ip, a.port))
    print('    Windows (PowerShell): irm "http://%s:%d/install.ps1?roll=ROLLNO" | iex' % (ip, a.port))
    print("    macOS   (Terminal)  : curl -fsSL http://%s:%d/install.sh | bash -s -- ROLLNO" % (ip, a.port))
    print()
    print("  Evidence log: %s" % store.log_path)
    print(line)
    sys.stdout.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
