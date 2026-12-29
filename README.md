<div align="center">

<img src="logo.png" alt="Institute of Engineering & Management, Kolkata" width="420">

# IEM Lab Monitoring Tool

**Real-time browser integrity monitoring for laboratory examinations**

![Python](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)
![Platforms](https://img.shields.io/badge/platform-Ubuntu%20%7C%20Windows%20%7C%20macOS-555)
![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-2f6b3a)
![License](https://img.shields.io/badge/license-MIT-7a1f2b)

[Features](#features) · [Screenshots](#screenshots) · [Quick start](#quick-start) · [Documentation](#documentation) · [Project structure](#project-structure) · [Author](#author) · [License](#license)

</div>

---

In a web-based lab exam, students may use only a few approved websites. The **IEM Lab Monitoring Tool** watches the browsers on every lab machine and alerts the faculty dashboard **the moment a student opens any other page or makes a web search**. Each alert carries the student's **IP address and roll number**.

**It does not block anything.** Students can open any website. Every page outside the permitted list is **recorded and alerted**, and the faculty decides what to do.

It works on **Ubuntu, Windows and macOS** lab machines, and one dashboard shows them all. It is written in plain Python with **no third-party packages**: faculty run one script, and each student runs one command.

> Internal code name: **LabExam**. You'll see it in file and folder names such as `~/.labexam`.

## Features

| | |
|---|---|
| 🔍 **Every page checked** | Reads each browser's own history database: Firefox, Chrome, Chromium, Edge, Brave, Opera, Vivaldi, Safari and more, in all profiles, including snap and flatpak installs |
| 🚨 **Instant alerts** | Violation alert with IP, roll number, URL and category, plus a sound and a desktop notification |
| 🔎 **Search capture** | Google, Bing, DuckDuckGo and other searches are shown with the search text |
| 🏷️ **Smart tags** | AI assistants (ChatGPT, Gemini…), Q&A sites (Stack Overflow, GeeksforGeeks…), and messaging or file-sharing sites |
| 🪪 **Machine identity** | Public IP (seen by the server), local IP, MAC address, adapters, computer name, user and OS for every machine. Warning if a machine switches networks mid-exam |
| 🕵️ **Tamper detection** | Private, incognito and InPrivate windows; unapproved browsers; deleted history; agent killed, stopped or restarted; machine offline |
| 🔒 **Hardening** | One admin command per machine disables private, incognito and guest windows and history deletion, so nothing goes unrecorded (no site is blocked) |
| 🖥️ **Cross-platform** | Ubuntu / Linux, Windows 10/11 and macOS students, mixed freely. The faculty machine can run any of them |
| ⚡ **One-command enrolment** | `wget … \| bash` on Ubuntu, `irm … \| iex` on Windows, `curl … \| bash` on macOS. No admin rights needed. Python is set up automatically on Windows and macOS |
| 📜 **Evidence register** | Every event is written to a JSONL log, with one-click CSV export |
| 🧹 **Clean exit** | *End examination* makes every agent uninstall itself |
| 🎨 **Academic dashboard** | Light and dark themes, live machine grid, alert feed, activity register, per-machine timeline |

## Screenshots

| Live monitor (light) | Live monitor (dark) |
|---|---|
| ![Live monitor, light theme](docs/screenshots/dashboard-light.png) | ![Live monitor, dark theme](docs/screenshots/dashboard-dark.png) |

<details>
<summary><b>Setup & Policy tab</b> (click to expand)</summary>

![Setup and policy tab](docs/screenshots/setup-and-policy.png)

</details>

<details>
<summary><b>Machine details</b>: identity, network (public / local IP, MAC) and timeline (click to expand)</summary>

![Machine details panel](docs/screenshots/machine-details.png)

</details>

## Quick start

**1. Faculty machine:** start the server, then open **http://localhost:8080**

```bash
python3 server.py          # Ubuntu / macOS      (on Windows: python server.py)
```

**2. Lab admin, once per student machine:** apply hardening (optional but recommended)

```bash
wget -qO- http://FACULTY_IP:8080/harden.sh | sudo bash        # Ubuntu
irm http://FACULTY_IP:8080/harden.ps1 | iex                   # Windows, PowerShell as Administrator
curl -fsSL http://FACULTY_IP:8080/harden.sh | sudo bash       # macOS Terminal
```

**3. Each student:** install the agent, with the student's own roll number in place of `ROLLNO`

```bash
wget -qO- http://FACULTY_IP:8080/install.sh | bash -s -- ROLLNO       # Ubuntu terminal
irm "http://FACULTY_IP:8080/install.ps1?roll=ROLLNO" | iex             # Windows PowerShell
curl -fsSL http://FACULTY_IP:8080/install.sh | bash -s -- ROLLNO      # macOS Terminal
```

**4. After the exam:** on the dashboard, go to **Setup & Policy**, click **Export register (CSV)**, then **End examination**.

The server prints all of these commands with your IP already filled in, and the dashboard has copy buttons for them. See the **[Setup Guide](docs/SETUP_GUIDE.md)** for the full walkthrough.

## Documentation

| Document | What's inside |
|---|---|
| 📘 **[Setup Guide](docs/SETUP_GUIDE.md)** | Step-by-step for faculty, lab admins and students, on Ubuntu, Windows and macOS, with troubleshooting |
| 🏗️ **[Architecture](docs/ARCHITECTURE.md)** | How it works: components, data flow, how history is read, how URLs are classified, how heavy alert traffic is handled, security model, limits |
| ⚖️ **[License](LICENSE)** | MIT License |

<details>
<summary><b>Jump straight to a topic</b></summary>

- Setup Guide
  - [Requirements](docs/SETUP_GUIDE.md#1-requirements)
  - [Faculty machine: Ubuntu](docs/SETUP_GUIDE.md#21-faculty-machine-on-ubuntu) · [Windows](docs/SETUP_GUIDE.md#22-faculty-machine-on-windows) · [macOS](docs/SETUP_GUIDE.md#23-faculty-machine-on-macos)
  - [Hardening the lab machines](docs/SETUP_GUIDE.md#3-step-1--hardening-lab-admin-once-per-machine)
  - [Enrolling students](docs/SETUP_GUIDE.md#4-step-2--enrolling-student-machines) · [macOS students](docs/SETUP_GUIDE.md#macos)
  - [During the exam](docs/SETUP_GUIDE.md#5-during-the-examination) · [After the exam](docs/SETUP_GUIDE.md#6-step-3--after-the-examination)
  - [Troubleshooting](docs/SETUP_GUIDE.md#8-troubleshooting)
  - [Running on a public / cloud server](docs/SETUP_GUIDE.md#10-running-the-server-on-a-public-or-cloud-server)
- Architecture
  - [System overview](docs/ARCHITECTURE.md#1-system-overview)
  - [How browser activity is captured](docs/ARCHITECTURE.md#3-the-agent-how-browser-activity-is-captured) · [Machine identity (IP / MAC)](docs/ARCHITECTURE.md#34-machine-identity-and-network-details)
  - [How data reaches the faculty machine](docs/ARCHITECTURE.md#4-how-data-reaches-the-faculty-machine)
  - [How URLs are classified](docs/ARCHITECTURE.md#5-the-server-classification-and-alerts)
  - [Handling many alerts and machines](docs/ARCHITECTURE.md#7-handling-many-machines-and-many-alerts)
  - [Security model](docs/ARCHITECTURE.md#8-security-model) · [Limitations](docs/ARCHITECTURE.md#10-limitations)

</details>

## Project structure

```text
iem-lab-monitoring-tool/
├── server.py              # Faculty server: receives agent reports, classifies every URL against the
│                          #   allow-list, raises alerts, writes the evidence log, serves the dashboard
│                          #   and the install / uninstall / hardening scripts (generated on request)
├── agent.py               # Student agent (one file for Ubuntu, Windows and macOS): reads browser history,
│                          #   detects open browsers / private windows / hardening, reports every 3 s
├── dashboard.html         # Faculty web dashboard (single page, no external libraries):
│                          #   live monitor, alert feed, activity register, setup & policy, themes
├── logo.png               # IEM-UEM banner shown at the top of the dashboard
├── LICENSE                # MIT License
├── README.md              # This file
├── .gitignore             # Keeps session logs, config.json and offline Python runtimes out of git
├── tests/
│   └── smoke_test.py      # Starts the server and checks every download, script and the alert pipeline
└── docs/
    ├── SETUP_GUIDE.md     # Installation and operation guide (faculty, lab admin, students)
    ├── ARCHITECTURE.md    # Design, data flow, scalability, security and limitations
    └── screenshots/
        ├── dashboard-light.png
        ├── dashboard-dark.png
        ├── setup-and-policy.png
        └── machine-details.png
```

These are created at runtime and are git-ignored:

```text
├── config.json            # Saved policy: permitted websites, approved browsers, exam title
├── sessions/              # One evidence log per server run: session-YYYYMMDD-HHMMSS.jsonl
├── python-embed.zip       # (optional) offline Python runtime that Windows students fetch over the LAN
└── python-mac-*.tar.gz    # (optional) offline Python runtimes that Mac students fetch over the LAN
```

There is no `install.sh` or `harden.ps1` file in the repository. **The installer and hardening scripts are built by `server.py` on request**, with the server's address (and the student's roll number) already filled in. See [Architecture §6](docs/ARCHITECTURE.md#6-scripts-generated-on-request).

## Requirements

- **Faculty machine:** Python 3.8+ (built into Ubuntu; install it from python.org on Windows; on macOS, `python3` works once Apple's Command Line Tools are installed, which macOS offers on first use). Every student machine must be able to reach it, on TCP port 8080 by default: on the same LAN, or on a server with a public IP (see [Setup Guide §10](docs/SETUP_GUIDE.md#10-running-the-server-on-a-public-or-cloud-server)).
- **Student machines:** Ubuntu or Linux with Python 3 (built in), Windows 10/11, or macOS 11+. On Windows and macOS, a private Python is set up automatically if it's missing.
- No `pip install`, no database server, no internet connection needed for monitoring.

## Testing

```bash
python3 tests/smoke_test.py
```

This starts the server on a free port and checks every route: dashboard, agent, and the install, uninstall and hardening scripts for all three operating systems. It also checks the values filled into the scripts and the script syntax, and sends a sample report to confirm a web search raises a violation. Run it before deploying a new version.

## Responsible use

This tool records browser activity on institution-owned lab machines during examinations. **Inform students before the exam that monitoring is in effect.** All data stays on the faculty machine (`sessions/`). Keep the logs only as long as your institution's examination policy requires.

## Author

**Rajdeep Das**
Research Fellow, IEM Kolkata (IEM AI Campus)
Department of CSE (AIML) and CSBS
PhD Scholar, Department of CSE, IEM-UEM Kolkata

## License

Released under the **[MIT License](LICENSE)**. The IEM and UEM names and logo belong to the Institute of Engineering & Management and the University of Engineering & Management, Kolkata, and are not covered by the licence.
