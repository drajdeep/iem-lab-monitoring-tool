# Architecture: IEM Lab Monitoring Tool

[← Back to README](../README.md) · [Setup Guide](SETUP_GUIDE.md)

This document explains **how the tool works**: what runs where, how browser activity is captured on a student machine, how it travels to the faculty machine, how each URL becomes an alert, and how the system copes with many machines and a burst of alerts.

## Contents

1. [System overview](#1-system-overview)
2. [Design principles](#2-design-principles)
3. [The agent: how browser activity is captured](#3-the-agent-how-browser-activity-is-captured) · [machine identity](#34-machine-identity-and-network-details)
4. [How data reaches the faculty machine](#4-how-data-reaches-the-faculty-machine)
5. [The server: classification and alerts](#5-the-server-classification-and-alerts)
6. [Scripts generated on request](#6-scripts-generated-on-request)
7. [Handling many machines and many alerts](#7-handling-many-machines-and-many-alerts)
8. [Security model](#8-security-model)
9. [Agent lifecycle and tamper detection](#9-agent-lifecycle-and-tamper-detection)
10. [Limitations](#10-limitations)
11. [HTTP API reference](#11-http-api-reference)

---

## 1. System overview

The system has three components. They talk over plain HTTP on the lab LAN.

```mermaid
flowchart LR
    subgraph S["Student machines (Ubuntu / Windows / macOS)"]
        B1["Firefox / Chrome / Edge / …<br/>history databases"] -->|read every 3 s| A1["agent.py"]
        B2["Running browsers,<br/>window titles,<br/>hardening policies"] -->|scan| A1
    end
    A1 -- "POST /api/report  (JSON, every 3 s)" --> SV
    SV -- "reply: interval / stop" --> A1
    subgraph F["Faculty machine"]
        SV["server.py<br/>classify · alert · store"] --> L[("sessions/*.jsonl<br/>evidence log")]
        SV --> C[("config.json<br/>policy")]
        D["dashboard.html<br/>(browser)"] -- "GET /api/state (every 1.5 s)" --> SV
    end
```

| Component | Runs on | Job |
|---|---|---|
| **`agent.py`** | every student machine | Collects facts: pages visited, browsers open, private windows, history deletion, hardening state. Sends them to the server. **Makes no decisions.** |
| **`server.py`** | faculty machine | Single source of truth: classifies every URL against the policy, raises alerts, tracks machine health, writes the evidence log, serves the dashboard and the installer scripts |
| **`dashboard.html`** | faculty's web browser | Shows the live state; plays alert sounds and desktop notifications; edits the policy |

## 2. Design principles

- **The agent reports and the server decides.** The allow-list is applied **on the server**. Changing the policy during an exam takes effect immediately, and nothing on student PCs needs updating.
- **Monitor, never block.** The tool records and alerts. Optional hardening only removes the browser features that leave *no record* (private and guest windows, history deletion).
- **Zero dependencies.** It uses only the Python standard library (`http.server`, `sqlite3`, `json`, `urllib`, `ctypes`). There's nothing to `pip install` and no database server.
- **Agents connect outward.** Students' machines open the connection, so the faculty machine needs one open port and student PCs need no open ports.
- **Ask the browser, not the network.** The browsers' own history is read instead of sniffing network traffic. That works over HTTPS, needs no root on student PCs, and gives exact URLs and search text.

## 3. The agent: how browser activity is captured

### 3.1 Main loop

```mermaid
flowchart TD
    S([start]) --> I{"another agent<br/>already running?"}
    I -- yes --> X([exit])
    I -- no --> L["loop"]
    L --> D{"10 s since last<br/>profile discovery?"}
    D -- yes --> DS["discover history DBs<br/>(all browsers, all profiles)"] --> P
    D -- no --> P["poll each history DB<br/>→ new visits into queue"]
    P --> K{"30 s since last<br/>hardening check?"} -- yes --> KS["read browser policies"] --> SC
    K -- no --> SC["scan open browsers<br/>+ window titles"]
    SC --> R["POST report<br/>(≤ 500 queued events)"]
    R -- success --> RM["remove sent events<br/>from queue"] --> CMD{"server says<br/>stop?"}
    R -- failure --> KEEP["keep events queued<br/>(server down)"] --> W
    CMD -- yes --> U([self-uninstall])
    CMD -- no --> W["sleep 3 s<br/>(1 s if backlog)"] --> L
```

| Timer | Interval | Source |
|---|---|---|
| Report and heartbeat | 3 s (set by the server; clamped to 1–30 s); 1 s while a backlog is draining | `main()` |
| Discovering new browser profiles | 10 s | `discover()` |
| Hardening-policy check | 30 s | `lock_status()` |
| Safety exit | 10 hours after start | `MAX_HOURS` |

### 3.2 Reading browser history

Every browser keeps its history in an **SQLite** database. The agent finds them all:

| Family | Database | Linux locations | Windows locations | macOS locations |
|---|---|---|---|---|
| Firefox-based (Firefox, LibreWolf, Waterfox, Tor…) | `places.sqlite` | `~/.mozilla/firefox/*/`, `~/snap/firefox/common/…`, flatpak | `%APPDATA%\Mozilla\Firefox\Profiles\*\` … | `~/Library/Application Support/Firefox/Profiles/*/` … |
| Chromium-based (Chrome, Chromium, Edge, Brave, Opera, Vivaldi, Yandex…) | `History` | `~/.config/google-chrome/*/`, `~/snap/chromium/…`, flatpak … | `%LOCALAPPDATA%\Google\Chrome\User Data\*\` … | `~/Library/Application Support/Google/Chrome/*/` … |
| Safari | `History.db` | n/a | n/a | `~/Library/Safari/` (needs **Full Disk Access**) |

Each database is polled every 3 s with the following steps (`HistorySource.poll()`):

1. **Change check.** Compare the size and modification time of `History`, `History-wal` and `History-journal` with the last poll. If nothing changed, skip, at almost no cost.
2. **Snapshot.** Copy the database and its `-wal` / `-journal` files into a temporary folder. The browser keeps its file open, so the agent never reads the live file. That avoids locking the browser, and SQLite replays the write-ahead log on the copy, so even uncommitted-to-main-file visits are seen. On Windows, if the copy fails, it falls back to an `immutable` read-only open.
3. **Incremental query.** Read only the rows **after the last visit ID seen**, at most 500 per poll:

   ```sql
   -- Firefox
   SELECT v.id, p.url, p.title, v.visit_date/1e6, v.visit_type
   FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id
   WHERE v.id > :last_id ORDER BY v.id LIMIT 500;
   -- Chromium
   SELECT v.id, u.url, u.title, v.visit_time/1e6 - 11644473600, v.transition & 255
   FROM visits v JOIN urls u ON u.id = v.url
   WHERE v.id > :last_id ORDER BY v.id LIMIT 500;
   -- Safari
   SELECT v.id, i.url, v.title, v.visit_time + 978307200, NOT v.load_successful
   FROM history_visits v JOIN history_items i ON i.id = v.history_item
   WHERE v.id > :last_id ORDER BY v.id LIMIT 500;
   ```
   Chromium stores time in microseconds since **1601-01-01**, and Safari in seconds since **2001-01-01**. The agent converts both to Unix time.
4. **Filter:**
   - **Sub-frames** (ads and embedded frames inside a page) are skipped: Firefox visit types 4 and 8, and Chromium core transitions 3 and 4. Safari's failed page loads are skipped too. Only pages the student actually navigated to are reported.
   - **Older history** (visits before the agent started, minus 10 s) is ignored, so history from previous classes never raises alerts.
   - **Duplicates** are dropped using a `(url, time)` set.
5. **History deletion.** If the row count or the maximum ID goes **down** between polls, a `history_cleared` event is queued.

### 3.3 Open browsers, private windows and hardening

| Check | Ubuntu / Linux | Windows | macOS |
|---|---|---|---|
| Which browsers are running | Reads `/proc/*/cmdline`, maps the executable name to a browser, ignores helper processes (`--type=…`, `-contentproc`) | `EnumWindows` → visible top-level windows → `QueryFullProcessImageNameW`, so only browsers **with a window** count (Edge idling in the background is ignored) | `ps -axww -o pid=,comm=` (full app path, for example `…/Google Chrome.app/Contents/MacOS/Google Chrome`) plus `-o args=` for flags; helper apps are ignored |
| Private window | Launch flags (`--incognito`, `-private-window`, …) and window titles via `xprop` (X11 / XWayland) | Window titles containing *InPrivate*, *Incognito* or *Private Browsing* | Launch flags only (window titles need Screen Recording permission), so **hardening is the main protection** |
| Hardened? | Policy files in `/etc/firefox/policies/`, `/etc/opt/chrome/policies/managed/` … | Registry under `HKLM\SOFTWARE\Policies\…` | Managed preferences in `/Library/Managed Preferences/` (`com.google.Chrome`, `com.microsoft.Edge`, `org.mozilla.firefox`) |
| Safari readable? | n/a | n/a | Reported as an *issue* if `History.db` exists but can't be read (no Full Disk Access) |

### 3.4 Machine identity and network details

Every 30 s the agent records **which network adapter it uses to reach the server**, plus every other IPv4 adapter. It uses only built-in tools:

| | How |
|---|---|
| Local IP in use | Opens a UDP socket "towards" the server address (no packet is sent) and asks the OS which local address it would use. This runs on every report |
| Ubuntu / Linux adapters | `ip -o -4 addr show` gives the adapter names and IPs; `/sys/class/net/<adapter>/address` gives the MAC (falls back to `hostname -I`) |
| macOS adapters | `ifconfig` blocks: the `ether` line gives the MAC, the `inet` lines give the IPs |
| Windows adapters | `ipconfig /all` split into adapter blocks. An adapter is identified by the IP it **owns** (from `gethostbyname_ex`), not by line labels, so it works on any Windows language and never mistakes the gateway, DNS server or subnet mask for the machine's address |
| Fallback MAC | `uuid.getnode()`, if it is a real hardware address |

The server compares each report with the previous one and raises a **warning** if the local IP or the MAC changes during the exam, for example when a student switches from the lab LAN to a phone hotspot.

> **Public IP vs local IP.** When the server is on another network, such as a cloud VM, every connection passes through the student network's router. The server then sees the router's **public IP**, shared by every machine behind it. The **local IP and MAC** come from the agent and identify the individual PC. The dashboard shows both. The public IP is observed by the server and can't be faked; the local IP and MAC are reported by the student's machine.

### 3.5 Single instance

Only one agent may run per user, enforced by an exclusive `flock` on `~/.labexam/agent.lock` (Linux and macOS) or a named mutex `Local\LabExamAgent` (Windows). This is what makes the Windows watchdog safe: Task Scheduler launches the agent every minute, and every launch except the first exits at once.

## 4. How data reaches the faculty machine

### 4.1 One report

Every 3 s the agent sends one `POST /api/report` with a JSON body:

```json
{
  "id": "4f1c…",                 "boot": "a81b22c09d1e",   "version": "2.1",
  "hostname": "lab-pc-07",       "user": "student",        "roll": "21CS045",
  "os": "Ubuntu 24.04.1 LTS",    "local_ip": "192.168.1.57", "profiles": 2,
  "browsers": [{"name": "Firefox", "private": false}],
  "titles":   [{"cls": "Navigator.firefox", "title": "PlantUML Web Server — Mozilla Firefox"}],
  "lock":     {"Firefox": true, "Google Chrome": true},
  "net":      {"local_ip": "192.168.1.57", "mac": "3C:7C:3F:1A:2B:4C", "iface": "enp3s0",
               "adapters": [{"iface": "enp3s0", "ip": "192.168.1.57", "mac": "3C:7C:3F:1A:2B:4C"}]},
  "arch": "x86_64", "python": "3.12.3", "agent_started": 1764921000.0, "issues": [],
  "events":   [
    {"type": "visit", "url": "https://www.google.com/search?q=jsp+login", "title": "jsp login - Google Search",
     "time": 1764921732.41, "browser": "Firefox"}
  ]
}
```

- **`net`** carries the machine's network identity ([§3.4](#34-machine-identity-and-network-details)). The server also records the **public IP** the report arrived from.
- **`id`** is a permanent machine identity, created at install and stored in `~/.labexam/id`. **`boot`** is new on every agent start, which is how restarts are detected.
- Even with no new visits, the report doubles as a **heartbeat**.
- The server replies `{"ok": true, "interval": 3}`, plus `"cmd": "stop"` after **End examination**.
- The agent never uses a system proxy for this request (`ProxyHandler({})`), so lab proxy settings don't interfere.

### 4.2 End to end: from a click to an alert

```mermaid
sequenceDiagram
    autonumber
    participant St as Student browser
    participant DB as History DB (disk)
    participant Ag as agent.py
    participant Sv as server.py
    participant Lg as sessions/*.jsonl
    participant Da as Dashboard
    St->>DB: student opens google.com/search?q=jsp+login
    Note over DB: Firefox writes immediately<br/>Chrome/Edge within ~10 s
    loop every 3 s
        Ag->>DB: size/mtime changed? → copy → read rows after last id
    end
    Ag->>Sv: POST /api/report {events:[visit …]}
    Sv->>Sv: classify(url) → not permitted, Google search, q="jsp login"
    Sv->>Lg: append event (one JSON line)
    Sv-->>Ag: {"ok":true,"interval":3}
    loop every 1.5 s
        Da->>Sv: GET /api/state?since=<last seq>
        Sv-->>Da: new events + machine states
    end
    Da->>Da: red card · sound · desktop notification
```

**Typical delay from click to alert:** Firefox about **1–5 s** (up to 3 s agent poll plus up to 1.5 s dashboard poll). Chrome and Edge about **2–15 s**, because those browsers commit history to disk in batches roughly every 10 s.

### 4.3 Reliable delivery

- **Queue with retry.** New events go into an in-memory queue. They are removed **only after the server confirms** the report. If the server is unreachable (the faculty machine rebooting, a cable pulled), events stay queued and are delivered when it comes back. The queue keeps up to **2,000** events, dropping the oldest beyond that.
- **Batching.** Each report carries at most **500** events. A backlog is drained over several reports, sent at 1 s intervals. *Tested:* 1,200 visits made while the server was down all arrived within seconds of it restarting.
- **Delivery semantics:** at-least-once. If a reply is lost after the server processed a report, the same events may be sent again, giving duplicate log lines but never lost ones.

## 5. The server: classification and alerts

### 5.1 Classifying a URL (`classify()`)

```mermaid
flowchart TD
    U["visit URL"] --> I{"browser-internal?<br/>about: chrome:// edge:// …"}
    I -- yes --> IG["ignore"]
    I -- no --> M{"host == entry or *.entry<br/>AND path starts with entry path?<br/>(www. and scheme ignored)"}
    M -- yes --> OK["✅ allowed — logged, no alert"]
    M -- no --> K{"known service?<br/>AI · code-answers · messaging"}
    K -- yes --> CAT["🔴 violation: Unauthorised site: host<br/>+ tag: AI assistant / Code-answers / Messaging"]
    K -- no --> SE{"known search engine?"}
    SE -- yes --> V1["🔴 violation: Searched on Google: “jsp login”"]
    SE -- no --> V2["🔴 violation: Unauthorised site: host"]
```

Example with the policy `plantuml.com`, `drajdeep.github.io/DiagramLab-IEM/`:

| URL | Result |
|---|---|
| `https://www.plantuml.com/plantuml/uml/…` | allowed (sub-domain plus any path) |
| `https://drajdeep.github.io/DiagramLab-IEM/index.html` | allowed (path prefix matches) |
| `https://drajdeep.github.io/other-repo/` | **violation** (same host, path not permitted) |
| `https://www.google.com/search?q=uml+sequence` | **violation**: *Searched on Google: "uml sequence"* |
| `https://chatgpt.com/` | **violation**, tagged *AI assistant* |
| `https://gemini.google.com/app` | **violation**, tagged *AI assistant* (known services are checked before search engines, so a Google sub-domain isn't mistaken for Google Search) |
| `about:newtab` | ignored |

### 5.2 Other alerts

| Condition (server side) | Severity |
|---|---|
| A browser appears in `browsers` that is not in the approved list | warning (once per opening) |
| `private: true` or a window title with *Private Browsing / Incognito / InPrivate* | warning (once until it closes) |
| `history_cleared` event | warning |
| Hardening status goes from locked to unlocked | warning |
| `boot` value changed (agent killed and restarted, or the PC rebooted) | warning |
| `stopping` event (agent got SIGTERM, for example `systemctl --user stop`) | warning |
| No report for **15 s**, checked by a watchdog thread every 2 s | warning: *agent stopped reporting* |
| Public IP changed | warning |
| Local IP changed (machine moved to another network or adapter) | warning |
| MAC address changed (another network adapter in use) | warning |

### 5.3 Storage

- **In memory:** a dictionary of machines and an ordered list of events. Each event has a global, increasing **sequence number** (`seq`).
- **On disk:** every event is appended as one JSON line to `sessions/session-YYYYMMDD-HHMMSS.jsonl` (line-buffered, so it's written immediately). This file is the **evidence log**. A new file starts for each server run. A typical event takes about 350 bytes, so 20,000 events come to about 7 MB.
- **Every event** carries the machine's public IP, local IP and MAC at the time of the event, so the evidence points to one physical PC even if it later changes networks.
- **CSV export:** `GET /api/export.csv` writes the in-memory events with readable timestamps. Columns: `seq, time, public_ip, local_ip, mac, roll, label, host, user, severity, kind, message, browser, category, url, title`.

## 6. Scripts generated on request

The repository contains no `.sh` or `.ps1` files. `server.py` holds them as templates and fills in the values when one is requested:

| URL | Built with |
|---|---|
| `/install.sh`, `/install.ps1?roll=…` | the server address **exactly as the student typed it** (from the HTTP `Host` header), and the roll number (only `A-Z a-z 0-9 _ . @ / -` are kept, so nothing can be injected into the script) |
| `/harden.sh`, `/harden.ps1?mode=undo` | lock or undo mode |
| `/uninstall.sh`, `/uninstall.ps1` | fixed |
| `/agent.py`, `/python-embed.zip`, `/python-mac-aarch64.tar.gz`, `/python-mac-x86_64.tar.gz` | files served from the repository folder (the Python runtimes only if you placed them there) |

So **a student command never needs editing beyond the roll number**, and if the faculty IP changes, new installs pick it up automatically.

**What the installers do:**

| Step | `install.sh` on Ubuntu | `install.sh` on macOS | `install.ps1` (Windows) |
|---|---|---|---|
| 1 | create `~/.labexam` | create `~/.labexam` | create `%LOCALAPPDATA%\labexam` |
| 2 | check for `python3` | find a working Python (Homebrew, python.org, or Apple's only if the Command Line Tools exist, so the install dialog is never triggered); if none, fetch `FACULTY/python-mac-<arch>.tar.gz`, else install a private Python with **uv** | find Python (`py -3`, `python.exe` not in WindowsApps); if none, fetch the embeddable runtime: first `FACULTY/python-embed.zip`, then python.org |
| 3 | download `agent.py`, save server address and roll number | same | same |
| 4 | **if root or passwordless sudo:** apply hardening | same | **if elevated:** apply hardening |
| 5 | register `labexam.service` (systemd user service, `Restart=always`), else `nohup setsid` | write LaunchAgent `in.iem.labexam` (`RunAtLoad`, `KeepAlive`) and `launchctl bootstrap` it | `HKCU\…\Run` entry plus Task Scheduler watchdog (every 1 min, 12 h) |
| 6 | start the agent | started by launchd | start `pythonw.exe agent.py` (no window) |

One `install.sh` serves both Ubuntu and macOS. It branches on `uname -s` and is written for **bash 3.2**, the version macOS ships. The shell script is wrapped in `main() { … }; main "$@"`, so it is fully read before it runs. That matters when it is piped from `wget` or `curl`.

## 7. Handling many machines and many alerts

### 7.1 Concurrency model

```mermaid
flowchart LR
    subgraph server.py
        direction TB
        T1["request thread<br/>(agent 1)"] & T2["request thread<br/>(agent 2)"] & T3["request thread<br/>(dashboard)"] --> LK{{"one RLock"}} --> ST[("machines + events")]
        WD["watchdog thread<br/>every 2 s"] --> LK
    end
```

- **One thread per HTTP request** (`ThreadingMixIn`, daemon threads). A slow or dead client can't hold up the others.
- **One lock** protects all shared state. Every critical section is short: parse, classify and append. Lock contention is negligible at lab scale.
- **Fixed, low load:** each agent sends one small request (about 1–2 KB) every 3 s, so 60 machines produce about **20 requests per second**.

### 7.2 Bursts and limits

| Mechanism | Where | Limit / behaviour |
|---|---|---|
| Request body size | server | 4 MB maximum, larger requests rejected |
| Events accepted per report | server | first 1,000 (the agent sends at most 500) |
| Events per report | agent | 500; the rest follow at 1 s intervals |
| Agent buffer while the server is down | agent | 2,000 events, oldest dropped first |
| Events kept in server memory | server | 50,000; at that point the oldest 10,000 are trimmed. **The JSONL log keeps everything** |
| Dashboard: first load | server | last 1,500 events |
| Dashboard: refresh | server | **only events with `seq > last seen`**, an incremental update every 1.5 s |
| Dashboard: memory | browser | last 8,000 events; feed draws the latest 250 and the register the latest 1,500 |
| Alert sound | browser | at most one beep every 1.5 s, however many alerts arrive |
| Unacknowledged counts | server | computed in **one pass** per refresh, not one pass per machine |
| Duplicate warnings | server | browser and private-window warnings fire **once per change**, not on every heartbeat |

### 7.3 Measured performance

Load test on a single server process: **60 simulated machines**, **19,200 history events** loaded first, then all 60 reporting every 3 s at the same time.

| Metric | Result |
|---|---|
| Ingesting 19,200 events (60 machines × 40 reports) | 2.4 s total |
| Report round-trip, median / 95th percentile | **2 ms / 7 ms** |
| Errors | 0 |
| Full dashboard refresh (60 machines, 1,500 events) | **10 ms** median |

The server is not the bottleneck for a lab of any realistic size.

## 8. Security model

| Concern | Measure |
|---|---|
| Students opening the dashboard | Dashboard and admin APIs are allowed only from **localhost**, or with a random **access key** (`secrets.token_urlsafe`) that changes every run. The key is set as an `HttpOnly; SameSite=Strict` cookie. Anyone else gets *403 faculty access only* |
| Students changing the policy or ending the exam | Same protection: `/api/config`, `/api/end`, `/api/ack`, `/api/label` are admin-only |
| Script injection through the roll number | Roll number is filtered to `[A-Za-z0-9_.@/-]` before it goes into `install.ps1` |
| Agent privileges | Runs as the **student user**; never needs admin rights. Hardening is a separate, explicit admin action |
| Data location | All data stays on the faculty machine. Nothing is sent to the internet |
| Reverse proxies | A request relayed by a proxy also arrives from localhost. Any request carrying `X-Forwarded-For`, `X-Real-IP`, `Forwarded` or `CF-Connecting-IP` is **never** treated as local, so it needs the key. With `--trust-proxy`, the student's real IP is taken from those headers, and `X-Forwarded-Proto: https` makes the installers use `https://` |
| Transport | Plain HTTP by default. Reports contain URLs, roll numbers and network identifiers, not passwords or page contents. When the server is on the internet, put it behind an HTTPS reverse proxy and start it with `--trust-proxy` |

Known gap: `/api/report` is open (agents have no credentials), so a technically skilled student could send **fake** reports. However, they can't hide their **real** agent's reports, and killing the real agent is itself alerted.

## 9. Agent lifecycle and tamper detection

```mermaid
stateDiagram-v2
    [*] --> Registered: install command
    Registered --> Online: first report
    Online --> Online: report every 3 s
    Online --> Offline: no report for 15 s (warning)
    Offline --> Online: reports again (info: reconnected)
    Online --> Restarted: new boot id (warning)
    Restarted --> Online
    Online --> Stopped: SIGTERM → "stopping" (warning)
    Stopped --> Online: auto-restart (systemd 2 s / launchd ~5 s / Task Scheduler ≤ 1 min)
    Online --> Removed: End examination → cmd stop → self-uninstall
    Removed --> [*]
```

| Tampering attempt | What the faculty sees |
|---|---|
| Kill the agent | *Agent stopped reporting* after 15 s, then *Agent was restarted* when the watchdog brings it back |
| `systemctl --user stop labexam` / `launchctl bootout …` | *Agent was stopped on the student machine* |
| Clear browser history | *Browser history was deleted* |
| Use a private, incognito or guest window | Warning when detectable. **Impossible once hardened** |
| Install or run another browser | *Unapproved browser opened: …* for every known browser name, and its history is read if it is Firefox- or Chromium-based |
| Remove hardening (needs admin) | *Hardening was removed on this machine* |
| Unplug the network | *Agent stopped reporting*; visits made meanwhile are **buffered and delivered** after reconnecting |

## 10. Limitations

- **Reachability.** Agents must be able to reach the server: on the same LAN, or on a server with a public IP or behind a reverse proxy ([Setup Guide §10](SETUP_GUIDE.md#10-running-the-server-on-a-public-or-cloud-server)).
- **Self-reported identity.** The local IP, MAC, computer name and roll number are reported by the student's machine, so a skilled student could fake them. The public IP is observed by the server.
- **Chrome and Edge delay.** These browsers commit history in batches about every 10 s.
- **Private and guest windows without hardening.** They write no history. Without hardening, incognito is detected only through launch flags or window titles. Window titles are unavailable on a pure Wayland session, and guest windows can't be detected at all. **Hardening closes this gap.**
- **macOS specifics.** Safari history needs Full Disk Access, granted once by an admin. Safari's Private Browsing can't be disabled without MDM (Safari is unapproved by default, so opening it is flagged). Window titles aren't read, so private windows opened from a menu are caught only by hardening. macOS support was validated by running the real Mac code paths under a simulated macOS (stand-in `uname`, `launchctl`, `defaults` and `ps`). Do a trial on a real Mac before relying on it.
- **Unknown browsers.** A browser not on the agent's name list, or a portable browser with a renamed executable, isn't recognised. Its history is read only if it uses a standard Firefox or Chromium profile location.
- **Admin students and second devices.** A student with admin rights can undo hardening (this is alerted). Phones and other devices are outside the reach of any software agent.
- **Single server process.** Machine state is in memory. Restarting the server starts a new session log, and agents re-register automatically.

## 11. HTTP API reference

| Method | Path | Access | Purpose |
|---|---|---|---|
| `POST` | `/api/report` | agents | Heartbeat plus events. Reply `{ok, interval[, cmd]}` |
| `GET` | `/api/state?since=SEQ&ackv=V` | admin | Machines, config, events after `SEQ`, acknowledgement state |
| `GET` | `/api/events?agent=ID` | admin | Full timeline of one machine |
| `GET` | `/api/export.csv` | admin | All events as CSV |
| `POST` | `/api/ack` | admin | `{seqs:[…]}` · `{agent:ID}` · `{all:true}` |
| `POST` | `/api/label` | admin | `{agent, label}`: rename a machine |
| `POST` | `/api/config` | admin | `{allow:[…], browsers:[…], title}` |
| `POST` | `/api/end` | admin | `{ended:true}` ends the exam (agents self-uninstall); `false` resumes |
| `POST` | `/api/forget` | admin | `{agent}`: remove a machine from the list |
| `GET` | `/` | admin | Dashboard |
| `GET` | `/install.sh`, `/install.ps1`, `/uninstall.sh`, `/uninstall.ps1`, `/harden.sh`, `/harden.ps1`, `/agent.py`, `/python-embed.zip`, `/logo.png` | open | Generated scripts and assets |

*Admin* means a request from localhost, or one carrying the access key (`?key=` once, then a cookie).

[← Back to README](../README.md) · [Setup Guide →](SETUP_GUIDE.md)
