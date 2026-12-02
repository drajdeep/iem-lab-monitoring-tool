# Setup Guide: IEM Lab Monitoring Tool

[← Back to README](../README.md) · [Architecture](ARCHITECTURE.md)

This guide covers a complete exam from start to finish, for **Ubuntu, Windows and macOS** lab machines.
`FACULTY_IP` means the IP address of the faculty machine, for example `192.168.1.10`. The server prints it when it starts.

## Contents

1. [Requirements](#1-requirements)
2. [Start the server (faculty machine)](#2-start-the-server-faculty-machine)
   - [2.1 Faculty machine on Ubuntu](#21-faculty-machine-on-ubuntu)
   - [2.2 Faculty machine on Windows](#22-faculty-machine-on-windows)
   - [2.3 Faculty machine on macOS](#23-faculty-machine-on-macos)
   - [2.4 Open the dashboard](#24-open-the-dashboard)
3. [Step 1 — Hardening (lab admin, once per machine)](#3-step-1--hardening-lab-admin-once-per-machine)
4. [Step 2 — Enrolling student machines](#4-step-2--enrolling-student-machines): [Ubuntu](#ubuntu) · [Windows](#windows) · [macOS](#macos)
5. [During the examination](#5-during-the-examination)
6. [Step 3 — After the examination](#6-step-3--after-the-examination)
7. [Configuring the policy](#7-configuring-the-policy)
8. [Troubleshooting](#8-troubleshooting)
9. [Command reference](#9-command-reference)
10. [Running the server on a public or cloud server](#10-running-the-server-on-a-public-or-cloud-server)

---

## 1. Requirements

| | Faculty machine | Student machines |
|---|---|---|
| Operating system | Ubuntu / Linux, Windows 10/11 or macOS | Ubuntu / Linux, Windows 10/11 or macOS 11+ (they can be mixed) |
| Python | 3.8+: built into Ubuntu; on Windows install it from [python.org](https://www.python.org/downloads/); on macOS accept the *Command Line Tools* offer the first time you run `python3` | Ubuntu: built in. Windows and macOS: **set up automatically** if missing |
| Network | Same LAN as the students; TCP port **8080** open | Must reach `FACULTY_IP:8080` |
| Rights | Normal user | Normal user to install the agent; **admin** only for hardening |

Nothing else is needed: no `pip install`, no database. Internet access is not needed for monitoring. It is only needed on Windows or macOS when Python has to be downloaded and you haven't provided the [offline Python files](#offline-python-for-windows-and-mac-students-optional).

> **Before exam day:** do a full trial on **one machine of each operating system** you use (enrol, visit a permitted site, visit a non-permitted site, open a private window, end the exam).

## 2. Start the server (faculty machine)

Download the repository from GitHub (**Code → Download ZIP**) and extract it, or clone it:

```bash
git clone https://github.com/<your-username>/iem-lab-monitoring-tool.git
```

### 2.1 Faculty machine on Ubuntu

```bash
cd iem-lab-monitoring-tool
sudo ufw allow 8080/tcp        # once, only if the Ubuntu firewall is enabled
python3 server.py              # use --port 9000 for a different port
```

### 2.2 Faculty machine on Windows

1. Install Python from python.org. On the first installer screen, tick **"Add python.exe to PATH"**.
2. Open the extracted folder, click the address bar, type `powershell` and press **Enter**.
3. Run:
   ```powershell
   python server.py
   ```
4. When **Windows Firewall** asks, tick **Private networks** and click **Allow access**. If you missed the prompt, go to *Windows Security → Firewall & network protection → Allow an app through firewall → Python*, and tick it.

### 2.3 Faculty machine on macOS

1. Open **Terminal** (Spotlight → "Terminal") in the extracted folder:
   ```bash
   cd ~/Downloads/iem-lab-monitoring-tool
   python3 server.py
   ```
2. If macOS offers to install the **Command Line Tools**, click **Install**, wait, then run `python3 server.py` again.
3. When macOS asks *"Do you want the application python3 to accept incoming network connections?"*, click **Allow**.

### 2.4 Open the dashboard

The server prints a banner like this:

```text
==================================================================
  IEM Lab Monitoring Tool (LabExam 2.1)
==================================================================
  Dashboard (this machine) : http://localhost:8080/
  Dashboard (other machine): http://192.168.1.10:8080/?key=Xy12AbCd
  Students run ONE command (replace ROLLNO):
    Ubuntu  (Terminal)  : wget -qO- http://192.168.1.10:8080/install.sh | bash -s -- ROLLNO
    Windows (PowerShell): irm "http://192.168.1.10:8080/install.ps1?roll=ROLLNO" | iex
    macOS   (Terminal)  : curl -fsSL http://192.168.1.10:8080/install.sh | bash -s -- ROLLNO
  Evidence log: .../sessions/session-20261205-100212.jsonl
==================================================================
```

- On the faculty machine, open **http://localhost:8080**.
- To watch from another computer, use the `?key=` link. The key changes every time the server starts.
- **Keep the terminal open** for the whole exam. Closing it stops the server.

## 3. Step 1 — Hardening (lab admin, once per machine)

Hardening turns off the browser features that keep **no history**: **Private, Incognito, InPrivate and Guest windows**, and **deleting history**. It applies to Firefox, Chrome and Edge, so every page a student opens is recorded. **No website is blocked.**

It needs admin rights, so do it **before exam day**. It stays in place after restarts until you undo it ([section 6](#6-step-3--after-the-examination)).

| | Command |
|---|---|
| **Ubuntu** (terminal; asks for the admin password) | `wget -qO- http://FACULTY_IP:8080/harden.sh \| sudo bash` |
| **Windows** (right-click Start → *Terminal (Admin)*) | `irm http://FACULTY_IP:8080/harden.ps1 \| iex` |
| **Windows**, from *cmd as administrator* | `powershell -NoProfile -ExecutionPolicy Bypass -Command "irm 'http://FACULTY_IP:8080/harden.ps1' \| iex"` |
| **macOS** (Terminal; asks for the admin password) | `curl -fsSL http://FACULTY_IP:8080/harden.sh \| sudo bash` |

Then **restart the browsers** (on a Mac: quit them with ⌘Q and reopen). To check that it worked, open `about:policies` in Firefox or `chrome://policy` / `edge://policy` in Chrome or Edge.

> **macOS notes:** hardening writes managed preferences (`/Library/Managed Preferences/`) for Chrome, Edge and Firefox. Safari's Private Browsing **cannot** be switched off without an MDM system. Safari isn't an approved browser by default, so opening it raises a warning. If your Macs are managed by an MDM, push the same settings through a configuration profile instead.

> **Automatic hardening:** if the student's install command (Step 2) is itself run with admin rights (root or passwordless sudo on Ubuntu or macOS, or an *Administrator* PowerShell or cmd on Windows), hardening is applied automatically.
> On Windows, a normal PowerShell is **not** elevated even when the account is an administrator. The title bar must say **"Administrator: …"**.

Each machine card on the dashboard shows **Hardened** or **Not hardened**.

## 4. Step 2 — Enrolling student machines

At the start of the exam, each student runs **one command**, with their own roll number in place of `ROLLNO`. No admin rights are needed.

### Ubuntu

Open a terminal (**Ctrl + Alt + T**):

```bash
wget -qO- http://FACULTY_IP:8080/install.sh | bash -s -- 21CS045
```

> The `O` in `-qO-` is a **capital letter O**, not zero.

### Windows

Right-click **Start → Terminal / Windows PowerShell**:

```powershell
irm "http://FACULTY_IP:8080/install.ps1?roll=21CS045" | iex
```

or, from **Command Prompt (cmd)**:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm 'http://FACULTY_IP:8080/install.ps1?roll=21CS045' | iex"
```

### macOS

Open **Terminal** (Spotlight → "Terminal"):

```bash
curl -fsSL http://FACULTY_IP:8080/install.sh | bash -s -- 21CS045
```

If the Mac has no usable Python, the installer sets up a **private copy** inside `~/.labexam` (one time, no admin rights needed, and nothing else on the Mac changes). It never triggers Apple's developer-tools install dialog.

**Safari (optional):** macOS protects Safari's history. To monitor pages opened in Safari, the lab admin grants **Full Disk Access** once. The installer prints the exact Python path to add:
*System Settings → Privacy & Security → Full Disk Access → **+** → press ⌘⇧G → paste the path → Open*, and switch it on.
Without this, the dashboard notes *"Safari history is not readable"*, and opening Safari still raises an *unapproved browser* warning.

### What the student sees

```text
Private browsing: LOCKED                      (or: not locked on this PC …)
LabExam agent is running. You may close this terminal now.
```

Within a few seconds, the machine appears under **Live Monitor** with its IP, roll number and an *Ubuntu*, *Windows* or *macOS* badge. The agent keeps running after the window is closed, and restarts if it's killed.

| | Ubuntu | Windows | macOS |
|---|---|---|---|
| Installed to | `~/.labexam/` | `%LOCALAPPDATA%\labexam\` | `~/.labexam/` |
| Runs as | systemd **user** service `labexam.service` (falls back to `nohup setsid`) | hidden `pythonw.exe` | launchd **LaunchAgent** `in.iem.labexam` |
| Starts at login | yes (service enabled) | yes (`HKCU\…\Run` entry) | yes (`RunAtLoad`) |
| Restarted if killed | within 2 s (`Restart=always`) | within 1 min (Task Scheduler task `LabExam`) | within about 5 s (`KeepAlive`) |

### Offline Python for Windows and Mac students (optional)

If a Windows PC or Mac has no Python, the installer downloads a private copy once. To avoid a whole lab downloading it from the internet at the same time, put these files next to `server.py`:

| For | Download | Save as |
|---|---|---|
| Windows | **`python-3.13.13-embed-amd64.zip`** ("Windows embeddable package (64-bit)") from python.org | `python-embed.zip` |
| Mac, Apple Silicon (M1/M2/M3/M4) | `cpython-3.13.*-aarch64-apple-darwin-install_only.tar.gz` from the [python-build-standalone releases](https://github.com/astral-sh/python-build-standalone/releases) | `python-mac-aarch64.tar.gz` |
| Mac, Intel | `cpython-3.13.*-x86_64-apple-darwin-install_only.tar.gz` from the same page | `python-mac-x86_64.tar.gz` |

Student machines then fetch it from the faculty machine over the LAN. The installers always try the faculty machine first. Without these files, Macs download a private Python with the [uv](https://github.com/astral-sh/uv) tool, and Windows downloads it from python.org.

## 5. During the examination

| Dashboard area | Use |
|---|---|
| **Stats bar** | Machines online / offline, unacknowledged violations and warnings, how many machines are hardened, pages checked |
| **Machine cards** | Show the public IP (as seen by the server) and, when different, the machine's **local IP**. A red card means a new alert. Use **Rename** to label a seat |
| **Machine details** (click a card) | **Identity:** roll no., computer name, logged-in user, OS. **Network:** public IP, local IP, **MAC address**, adapter, and every adapter with its IP and MAC. **Monitoring:** agent version and start time, hardening, browsers. Then the machine's full **timeline** |
| **Alert feed** | Live list of alerts, filtered as *Alerts / Violations / All*. **Acknowledge** clears the red state |
| **Activity Register** | Every event, searchable and filterable |
| **🔔 / 🖥 / ◐** | Alert sound on or off · desktop notifications · light or dark theme |

What raises an alert:

| Severity | Trigger |
|---|---|
| 🔴 **Violation** | Any page outside the permitted list · any web search (the search text is shown) · AI assistant, Q&A or messaging sites (tagged) |
| 🟠 **Warning** | Private, incognito or InPrivate window · unapproved browser opened · history deleted · hardening removed · agent stopped, killed or restarted · machine silent for 15 s |
| 🟢 **Allowed** | Permitted page: recorded, no alert |

## 6. Step 3 — After the examination

1. **Setup & Policy → Export register (CSV)** saves the full record.
2. **End examination & remove agents**: each connected agent **uninstalls itself** the next time it reports, within about 3 s.
3. Stop the server with **Ctrl + C**.
4. **Undo hardening** if the machines are used for other classes. This needs admin rights, and the server must still be running:

| | Command |
|---|---|
| Ubuntu | `wget -qO- http://FACULTY_IP:8080/harden.sh \| sudo bash -s -- --undo` |
| Windows (Admin) | `irm "http://FACULTY_IP:8080/harden.ps1?mode=undo" \| iex` |
| macOS | `curl -fsSL http://FACULTY_IP:8080/harden.sh \| sudo bash -s -- --undo` |

> *End examination* does **not** undo hardening, because the agent runs without admin rights. Many labs simply leave hardening on permanently. It doesn't block any website.

The evidence log stays in `sessions/session-*.jsonl` on the faculty machine, with one JSON line per event.

## 7. Configuring the policy

Under **Setup & Policy → Permitted resources**:

- **Permitted websites**, one per line:
  - `plantuml.com` permits the domain **and all sub-domains** (`www.plantuml.com`, …).
  - `drajdeep.github.io/DiagramLab-IEM/` permits **only that path** on that host.
  - `http`/`https` and a leading `www.` are ignored when matching.
- **Approved browsers:** any other browser raises a warning when it opens.
- **Examination title:** shown at the top of the dashboard.

Click **Save policy**. Changes apply immediately and are stored in `config.json`. Browser-internal pages (new tab, settings) are always allowed.

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Unable to connect to the remote server` (Windows) or `wget` hangs (Ubuntu) | The server isn't running, the IP is wrong (it can change between networks: check the server banner, `hostname -I` or `ipconfig`), the firewall is blocking port 8080 ([2.1](#21-faculty-machine-on-ubuntu), [2.2](#22-faculty-machine-on-windows)), or the machines are on different networks. Test with `Test-NetConnection FACULTY_IP -Port 8080` (Windows) or open `http://FACULTY_IP:8080/install.sh` in a browser. |
| `wget: invalid option -- '0'` | A zero was typed instead of the capital letter **O** in `-qO-`. |
| Card says **Not hardened** | Run [Step 1](#3-step-1--hardening-lab-admin-once-per-machine) on that PC as admin, then restart the browsers. |
| Chrome or Edge visits arrive late | Chrome and Edge save their history about every **10 s**, so alerts can lag by that much. Firefox alerts arrive within about 3 s. |
| Windows: *Could not download Python* | The PC has no internet access. Provide [`python-embed.zip`](#offline-python-for-windows-and-mac-students-optional). |
| macOS: *Could not set up Python* | The Mac has no internet access. Provide [`python-mac-…tar.gz`](#offline-python-for-windows-and-mac-students-optional). |
| macOS: *Safari history is not readable* | Grant Full Disk Access to the Python path the installer printed ([macOS](#macos)). |
| macOS: `curl: (7) Failed to connect` | Same causes as "Unable to connect" above. On the faculty Mac, check *System Settings → Network → Firewall*. |
| Machine shows **Offline** | The PC was shut down, the network cable was unplugged, or the agent was killed. If it comes back, a *reconnected* or *restarted* entry is logged. |
| Dashboard says *faculty access only* | You opened it from another computer without the key. Use the `?key=` link printed by the server. |
| The card's IP isn't the machine's IP, or several machines show the same IP | The server is on another network, so it sees each network's **public** IP (shared by every PC behind the router). The machine's own **local IP** is shown under it, and its **MAC address** in the machine details. |

**Removing the agent without the server**, on a Windows student PC in PowerShell, as the student who installed it:

```powershell
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" | Where-Object { $_.CommandLine -like '*labexam*agent.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Remove-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name LabExam -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName LabExam -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\labexam" -ErrorAction SilentlyContinue
```

On Ubuntu:

```bash
systemctl --user disable --now labexam.service; rm -f ~/.config/systemd/user/labexam.service; pkill -f .labexam/agent.py; rm -rf ~/.labexam
```

On macOS:

```bash
launchctl bootout gui/$(id -u)/in.iem.labexam; rm -f ~/Library/LaunchAgents/in.iem.labexam.plist; pkill -f .labexam/agent.py; rm -rf ~/.labexam
```

## 9. Command reference

| Purpose | Ubuntu | Windows (PowerShell) | macOS |
|---|---|---|---|
| Start server | `python3 server.py [--port N]` | `python server.py [--port N]` | `python3 server.py [--port N]` |
| Harden (admin) | `wget -qO- http://FACULTY_IP:8080/harden.sh \| sudo bash` | `irm http://FACULTY_IP:8080/harden.ps1 \| iex` | `curl -fsSL http://FACULTY_IP:8080/harden.sh \| sudo bash` |
| Install agent | `wget -qO- http://FACULTY_IP:8080/install.sh \| bash -s -- ROLLNO` | `irm "http://FACULTY_IP:8080/install.ps1?roll=ROLLNO" \| iex` | `curl -fsSL http://FACULTY_IP:8080/install.sh \| bash -s -- ROLLNO` |
| Remove agent | `wget -qO- http://FACULTY_IP:8080/uninstall.sh \| bash` | `irm http://FACULTY_IP:8080/uninstall.ps1 \| iex` | `curl -fsSL http://FACULTY_IP:8080/uninstall.sh \| bash` |
| Undo hardening (admin) | `wget -qO- http://FACULTY_IP:8080/harden.sh \| sudo bash -s -- --undo` | `irm "http://FACULTY_IP:8080/harden.ps1?mode=undo" \| iex` | `curl -fsSL http://FACULTY_IP:8080/harden.sh \| sudo bash -s -- --undo` |

## 10. Running the server on a public or cloud server

The server can also run on a VM with a public IP, so students on **other networks** can be monitored.

1. Copy the repository to the VM and start it: `python3 server.py`.
2. Open port **8080** in the VM's firewall *and* in the cloud provider's security group or network rules.
3. Students use the VM's public address in their commands, for example `wget -qO- http://203.0.113.10:8080/install.sh | bash -s -- ROLLNO`.
4. Open the dashboard from your own computer with the `?key=` link the server prints. Keep that link private, because it gives full control.

**Recommended for regular use: HTTPS through a reverse proxy.** Put the server behind nginx, Caddy or Cloudflare Tunnel on the same VM, and start it with:

```bash
python3 server.py --trust-proxy
```

With `--trust-proxy`, the server takes each student's real IP from the proxy headers. The generated install commands use `https://` automatically. Requests that come through the proxy **always** need the key, even though they arrive from the VM itself.

> Without `--trust-proxy` behind a proxy, every student would appear with the proxy's address (`127.0.0.1`). The dashboard is still protected, but the IPs would be useless.

What you see for a remote student:

| Field | Meaning |
|---|---|
| **Public IP** (card heading) | The student network's internet address, as seen by the server. Shared by all machines behind the same router, and can't be faked |
| **Local IP** (under it) | The PC's own address on its network (what `ipconfig` / `hostname -I` shows) |
| **MAC address** (machine details) | The network adapter's hardware address: identifies the physical PC |

[← Back to README](../README.md) · [Architecture →](ARCHITECTURE.md)
