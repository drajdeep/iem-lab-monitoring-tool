#!/usr/bin/env python3
"""
LabExam agent - runs on each student machine during the exam.
Supports Ubuntu / Linux, Windows and macOS. Every 3 s it reports to the faculty server:
  * every page visited in Firefox, Chrome, Chromium, Edge, Brave, Opera, Vivaldi, ...
    (read from the browsers' own history databases - all profiles; snap/flatpak on Linux)
  * which browsers are open, and whether a Private / Incognito / InPrivate window is open
  * deletion of browser history
Python 3 standard library only. Installed by install.sh (Linux) or install.ps1 (Windows);
removes itself when the faculty ends the exam. (install.sh covers both Linux and macOS.)
"""
import getpass
import glob
import json
import os
import platform
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from urllib import request

VERSION = "2.1"
WINDOWS = os.name == "nt"
MAC = sys.platform == "darwin"
MAC_LABEL = "in.iem.labexam"                    # launchd LaunchAgent label on macOS
HOME = os.path.expanduser("~")
LOCALAPPDATA = os.environ.get("LOCALAPPDATA", os.path.join(HOME, "AppData", "Local"))
APPDATA = os.environ.get("APPDATA", os.path.join(HOME, "AppData", "Roaming"))
DIR = os.path.join(LOCALAPPDATA, "labexam") if WINDOWS else os.path.join(HOME, ".labexam")
START = time.time()
MAX_HOURS = 10                      # safety net: agent exits by itself after this
BATCH = 500                         # max events per report; a backlog is drained over several reports
BOOT = uuid.uuid4().hex[:12]


def read_file(p, default=""):
    try:
        with open(p, encoding="utf-8-sig") as f:
            return f.read().strip()
    except Exception:
        return default


SERVER = (sys.argv[1] if len(sys.argv) > 1 else read_file(os.path.join(DIR, "server"))).rstrip("/")
ROLL = read_file(os.path.join(DIR, "roll"))
AGENT_ID = read_file(os.path.join(DIR, "id"))
if not AGENT_ID:
    AGENT_ID = uuid.uuid4().hex
    try:
        os.makedirs(DIR, exist_ok=True)
        with open(os.path.join(DIR, "id"), "w") as f:
            f.write(AGENT_ID)
    except Exception:
        pass


def os_label():
    if WINDOWS:
        return "Windows " + platform.release()
    if MAC:
        return ("macOS " + (platform.mac_ver()[0] or "")).strip()
    try:
        for line in open("/etc/os-release"):
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except Exception:
        pass
    return platform.system()


# --------------------------------------------------------------------------- history locations
L, R = LOCALAPPDATA, APPDATA
if WINDOWS:
    FIREFOX_GLOBS = [
        ("Firefox", R + r"\Mozilla\Firefox\Profiles\*\places.sqlite"),
        ("LibreWolf", R + r"\librewolf\Profiles\*\places.sqlite"),
        ("Waterfox", R + r"\Waterfox\Profiles\*\places.sqlite"),
        ("Floorp", R + r"\Floorp\Profiles\*\places.sqlite"),
        ("Zen", R + r"\zen\Profiles\*\places.sqlite"),
        ("Tor Browser", HOME + r"\Desktop\Tor Browser\Browser\TorBrowser\Data\Browser\*\places.sqlite"),
    ]
    CHROMIUM_BASES = [
        ("Google Chrome", L + r"\Google\Chrome\User Data"), ("Google Chrome", L + r"\Google\Chrome Beta\User Data"),
        ("Chromium", L + r"\Chromium\User Data"), ("Edge", L + r"\Microsoft\Edge\User Data"),
        ("Brave", L + r"\BraveSoftware\Brave-Browser\User Data"), ("Vivaldi", L + r"\Vivaldi\User Data"),
        ("Opera", R + r"\Opera Software\Opera Stable"), ("Opera GX", R + r"\Opera Software\Opera GX Stable"),
        ("Yandex", L + r"\Yandex\YandexBrowser\User Data"), ("Thorium", L + r"\Thorium\User Data"),
        ("Arc", L + r"\Packages\TheBrowserCompany.Arc_ttt1ap7aakyb4\LocalCache\Local\Arc\User Data"),
    ]
elif MAC:
    AS = "~/Library/Application Support/"
    FIREFOX_GLOBS = [
        ("Firefox", AS + "Firefox/Profiles/*/places.sqlite"),
        ("LibreWolf", AS + "librewolf/Profiles/*/places.sqlite"),
        ("Waterfox", AS + "Waterfox/Profiles/*/places.sqlite"),
        ("Floorp", AS + "Floorp/Profiles/*/places.sqlite"),
        ("Zen", AS + "zen/Profiles/*/places.sqlite"),
        ("Tor Browser", AS + "TorBrowser-Data/Browser/*/places.sqlite"),
    ]
    CHROMIUM_BASES = [
        ("Google Chrome", AS + "Google/Chrome"), ("Google Chrome", AS + "Google/Chrome Beta"),
        ("Chromium", AS + "Chromium"), ("Edge", AS + "Microsoft Edge"),
        ("Brave", AS + "BraveSoftware/Brave-Browser"), ("Vivaldi", AS + "Vivaldi"),
        ("Opera", AS + "com.operasoftware.Opera"), ("Opera GX", AS + "com.operasoftware.OperaGX"),
        ("Yandex", AS + "Yandex/YandexBrowser"), ("Arc", AS + "Arc/User Data"), ("Thorium", AS + "Thorium"),
    ]
    SAFARI_DB = os.path.expanduser("~/Library/Safari/History.db")
else:
    FIREFOX_GLOBS = [
        ("Firefox", "~/.mozilla/firefox/*/places.sqlite"),
        ("Firefox", "~/snap/firefox/common/.mozilla/firefox/*/places.sqlite"),
        ("Firefox", "~/.var/app/org.mozilla.firefox/.mozilla/firefox/*/places.sqlite"),
        ("LibreWolf", "~/.librewolf/*/places.sqlite"),
        ("LibreWolf", "~/.var/app/io.gitlab.librewolf-community/.librewolf/*/places.sqlite"),
        ("Waterfox", "~/.waterfox/*/places.sqlite"),
        ("Tor Browser", "~/.local/share/torbrowser/tbb/*/tor-browser*/Browser/TorBrowser/Data/Browser/*/places.sqlite"),
    ]
    CHROMIUM_BASES = [
        ("Google Chrome", "~/.config/google-chrome"), ("Google Chrome", "~/.config/google-chrome-beta"),
        ("Google Chrome", "~/.var/app/com.google.Chrome/config/google-chrome"),
        ("Chromium", "~/.config/chromium"), ("Chromium", "~/snap/chromium/common/chromium"),
        ("Chromium", "~/.var/app/org.chromium.Chromium/config/chromium"),
        ("Brave", "~/.config/BraveSoftware/Brave-Browser"),
        ("Brave", "~/snap/brave/current/.config/BraveSoftware/Brave-Browser"),
        ("Brave", "~/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"),
        ("Edge", "~/.config/microsoft-edge"), ("Edge", "~/.var/app/com.microsoft.Edge/config/microsoft-edge"),
        ("Vivaldi", "~/.config/vivaldi"), ("Opera", "~/.config/opera"),
        ("Opera", "~/snap/opera/current/.config/opera"), ("Yandex", "~/.config/yandex-browser"),
    ]


class HistorySource(object):
    def __init__(self, path, browser, kind):
        self.path, self.browser, self.kind = path, browser, kind
        self.sig = None
        self.last_id = 0
        self.last_count = None
        self.reported = set()

    def signature(self):
        sig = []
        for suf in ("", "-wal", "-journal"):
            try:
                st = os.stat(self.path + suf)
                sig.append((suf, st.st_size, st.st_mtime))
            except OSError:
                pass
        return tuple(sig) or None

    def open_db(self, tmpd):
        db = os.path.join(tmpd, "h.db")
        try:
            for suf in ("", "-wal", "-journal"):
                if os.path.exists(self.path + suf):
                    shutil.copyfile(self.path + suf, db + suf)
            return sqlite3.connect(db, timeout=2)
        except (OSError, IOError):
            # Windows: file held open by the browser - read it in place without locking
            from urllib.parse import quote
            path = self.path.replace("\\", "/")
            if not path.startswith("/"):
                path = "/" + path                      # C:/... -> /C:/...
            return sqlite3.connect("file:" + quote(path, safe="/:") + "?mode=ro&immutable=1", uri=True, timeout=2)

    def poll(self):
        sig = self.signature()
        if sig is None or sig == self.sig:
            return []
        tmpd = tempfile.mkdtemp(prefix="labexam")
        out = []
        try:
            con = self.open_db(tmpd)
            if self.kind == "ff":
                cnt, mx = con.execute("SELECT COUNT(*), COALESCE(MAX(id),0) FROM moz_historyvisits").fetchone()
                q = ("SELECT v.id, p.url, COALESCE(p.title,''), v.visit_date/1000000.0, v.visit_type "
                     "FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id "
                     "WHERE v.id > ? ORDER BY v.id LIMIT 500")
                skip = (4, 8)                    # embedded / framed-link visits (sub-frames)
            elif self.kind == "sf":                  # Safari: seconds since 2001-01-01
                cnt, mx = con.execute("SELECT COUNT(*), COALESCE(MAX(id),0) FROM history_visits").fetchone()
                q = ("SELECT v.id, i.url, COALESCE(v.title,''), v.visit_time + 978307200, "
                     "CASE WHEN v.load_successful = 0 THEN 1 ELSE 0 END "
                     "FROM history_visits v JOIN history_items i ON i.id=v.history_item "
                     "WHERE v.id > ? ORDER BY v.id LIMIT 500")
                skip = (1,)                      # failed loads
            else:
                cnt, mx = con.execute("SELECT COUNT(*), COALESCE(MAX(id),0) FROM visits").fetchone()
                q = ("SELECT v.id, u.url, COALESCE(u.title,''), v.visit_time/1000000.0 - 11644473600, "
                     "v.transition & 255 FROM visits v JOIN urls u ON u.id=v.url "
                     "WHERE v.id > ? ORDER BY v.id LIMIT 500")
                skip = (3, 4)                    # auto / manual sub-frame
            if self.last_count is not None and (cnt < self.last_count or mx < self.last_id):
                out.append({"type": "history_cleared", "browser": self.browser})
                if mx < self.last_id:
                    self.last_id = 0
            rows = con.execute(q, (self.last_id,)).fetchall()
            con.close()
            for vid, url, title, t, vtype in rows:
                if t is None or t < START - 10 or vtype in skip:
                    continue
                key = (url, round(t, 2))
                if key in self.reported:
                    continue
                self.reported.add(key)
                out.append({"type": "visit", "url": url, "title": title, "time": t, "browser": self.browser})
            if len(rows) == 500:
                self.last_id = rows[-1][0]       # more to read: leave sig unset so we poll again
            else:
                self.last_id = mx
                self.sig = sig
            self.last_count = cnt
        except Exception:
            pass                                 # DB busy / mid-write: try again next round
        finally:
            shutil.rmtree(tmpd, ignore_errors=True)
        return out


def discover(sources):
    found = []
    for browser, pattern in FIREFOX_GLOBS:
        for p in glob.glob(os.path.expanduser(pattern)):
            found.append((p, browser, "ff"))
    for browser, base in CHROMIUM_BASES:
        base = os.path.expanduser(base)
        for p in glob.glob(os.path.join(base, "*", "History")) + glob.glob(os.path.join(base, "History")):
            found.append((p, browser, "cr"))
    if MAC:
        safari_check(found)
    for p, browser, kind in found:
        if p not in sources:
            sources[p] = HistorySource(p, browser, kind)
    return sources


ISSUES = set()                                   # problems worth showing on the dashboard


def safari_check(found):
    """Safari history is protected by macOS privacy controls: readable only with Full Disk Access."""
    if not (os.path.exists("/Applications/Safari.app") or
            os.path.exists("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app")):
        return
    try:
        with open(SAFARI_DB, "rb") as f:
            f.read(16)
        found.append((SAFARI_DB, "Safari", "sf"))
        ISSUES.discard("safari_no_access")
    except FileNotFoundError:
        ISSUES.discard("safari_no_access")       # Safari never used by this user yet
    except (PermissionError, OSError):
        ISSUES.add("safari_no_access")


# --------------------------------------------------------------------------- open browsers + window titles
BIN_MAP = {
    "firefox": "Firefox", "firefox-bin": "Firefox", "firefox-esr": "Firefox", "firefox.real": "Firefox",
    "chrome": "Google Chrome", "google-chrome": "Google Chrome", "google-chrome-stable": "Google Chrome",
    "chromium": "Chromium", "chromium-browser": "Chromium", "brave": "Brave", "brave-browser": "Brave",
    "msedge": "Edge", "microsoft-edge": "Edge", "opera": "Opera", "vivaldi": "Vivaldi", "vivaldi-bin": "Vivaldi",
    "yandex_browser": "Yandex", "epiphany": "GNOME Web", "epiphany-browser": "GNOME Web", "falkon": "Falkon",
    "konqueror": "Konqueror", "midori": "Midori", "qutebrowser": "qutebrowser", "librewolf": "LibreWolf",
    "waterfox": "Waterfox", "palemoon": "Pale Moon", "seamonkey": "SeaMonkey", "lynx": "Lynx (text)",
    "w3m": "w3m (text)", "links": "Links (text)", "elinks": "ELinks (text)", "min": "Min",
    # Windows executables (matched without .exe)
    "iexplore": "Internet Explorer", "arc": "Arc", "thorium": "Thorium", "floorp": "Floorp", "zen": "Zen",
    "mullvadbrowser": "Mullvad Browser",
    # macOS application executables (Contents/MacOS/<name>)
    "google chrome": "Google Chrome", "microsoft edge": "Edge", "brave browser": "Brave", "safari": "Safari",
    "orion": "Orion", "duckduckgo": "DuckDuckGo", "yandex": "Yandex", "sigmaos": "SigmaOS",
    "google chrome beta": "Google Chrome",
}
PRIVATE_FLAGS = ("--incognito", "-incognito", "-private-window", "--private-window", "-private", "--private",
                 "--inprivate", "-inprivate")
PRIVATE_TITLE = re.compile(r"private browsing|incognito|inprivate", re.I)


def name_for_exe(path):
    low = path.lower().replace("\\", "/")
    base = os.path.basename(low)
    if base.endswith(".exe"):
        base = base[:-4]
    if base == "browser" and "yandex" in low:
        return "Yandex"
    if base == "opera" and "gx" in low:
        return "Opera GX"
    name = BIN_MAP.get(base)
    if not name:
        return None
    if name == "Google Chrome" and "chromium" in low:
        name = "Chromium"
    if name == "Firefox" and ("tor-browser" in low or "tor browser" in low or "torbrowser" in low):
        name = "Tor Browser"
    return name


def scan_linux():
    """Running browsers from /proc (+ private-mode launch flags), window titles via xprop."""
    found = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                raw = f.read()
        except Exception:
            continue
        args = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
        if not args:
            continue
        name = name_for_exe(args[0])
        if not name or any(a.startswith("--type=") for a in args) or "-contentproc" in args:
            continue                                   # helper / renderer processes
        b = found.setdefault(name, {"name": name, "private": False})
        if any(a in PRIVATE_FLAGS for a in args):
            b["private"] = True
    return list(found.values()), xprop_titles()


def xprop_titles():
    if not shutil.which("xprop"):
        return None
    env = dict(os.environ)
    env.setdefault("DISPLAY", ":0")
    try:
        def run(args):
            return subprocess.run(args, env=env, timeout=2, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL).stdout.decode("utf-8", "replace")
        ids = re.findall(r"0x[0-9a-fA-F]+", run(["xprop", "-root", "_NET_CLIENT_LIST"]))
        if not ids:
            return None
        out = []
        for wid in ids[:60]:
            r = run(["xprop", "-id", wid, "WM_CLASS", "_NET_WM_NAME"])
            cls = re.search(r'WM_CLASS[^=]*=\s*(.*)', r)
            nm = re.search(r'_NET_WM_NAME[^=]*=\s*"(.*)"', r)
            if cls and re.search(r"firefox|chrom|brave|edge|opera|vivaldi|epiphany|falkon|konqueror|midori|"
                                 r"librewolf|waterfox|tor|qutebrowser|yandex", cls.group(1), re.I):
                out.append({"cls": cls.group(1)[:80], "title": nm.group(1) if nm else ""})
        return out
    except Exception:
        return None


def scan_windows():
    """Browsers that have a visible window (so Edge idling in the background is ignored) + titles."""
    import ctypes
    from ctypes import wintypes
    user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
    found, titles, cache = {}, [], {}

    def exe_of(pid):
        if pid in cache:
            return cache[pid]
        path = ""
        h = kernel32.OpenProcess(0x1000, False, pid)          # PROCESS_QUERY_LIMITED_INFORMATION
        if h:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(1024)
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                path = buf.value
            kernel32.CloseHandle(h)
        cache[pid] = path
        return path

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def cb(hwnd, _):
        if not user32.IsWindowVisible(hwnd) or user32.GetWindow(hwnd, 4):   # skip owned popups
            return True
        n = user32.GetWindowTextLengthW(hwnd)
        if n <= 0:
            return True
        buf = ctypes.create_unicode_buffer(n + 1)
        user32.GetWindowTextW(hwnd, buf, n + 1)
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        name = name_for_exe(exe_of(pid.value))
        if name:
            b = found.setdefault(name, {"name": name, "private": False})
            if PRIVATE_TITLE.search(buf.value):
                b["private"] = True
            titles.append({"cls": name, "title": buf.value[:200]})
        return True

    try:
        user32.EnumWindows(cb, 0)
    except Exception:
        return [], None
    return list(found.values()), titles


def scan_mac():
    """Running browsers via ps (full executable path + arguments). Window titles are not available on
    macOS without Screen Recording permission, so private windows are caught by hardening instead."""
    def ps(field):
        out = subprocess.run(["ps", "-axww", "-o", "pid=,%s=" % field], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=4).stdout.decode("utf-8", "replace")
        res = {}
        for line in out.splitlines():
            line = line.strip()
            if " " in line:
                pid, rest = line.split(None, 1)
                res[pid] = rest
        return res
    comm, args = ps("comm"), ps("args")
    found = {}
    for pid, exe in comm.items():
        name = name_for_exe(exe)
        if not name:
            continue
        a = args.get(pid, "")
        if "--type=" in a or "-contentproc" in a:
            continue                                   # helper processes
        b = found.setdefault(name, {"name": name, "private": False})
        if any((" " + f) in a for f in PRIVATE_FLAGS):
            b["private"] = True
    return list(found.values()), None


def scan():
    try:
        if MAC:
            return scan_mac()
        return scan_windows() if WINDOWS else scan_linux()
    except Exception:
        return [], None


# --------------------------------------------------------------------------- hardening (private-browsing lock) status
def _installed():
    if WINDOWS:
        pf = [os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
        has = lambda rel: any(os.path.exists(os.path.join(b, rel)) for b in pf + [LOCALAPPDATA])
        out = {"Edge": True}
        if has(r"Google\Chrome\Application\chrome.exe"):
            out["Google Chrome"] = True
        if has(r"Mozilla Firefox\firefox.exe"):
            out["Firefox"] = True
        return out
    if MAC:
        out = {}
        for name, app in (("Firefox", "Firefox"), ("Google Chrome", "Google Chrome"), ("Edge", "Microsoft Edge")):
            if os.path.exists("/Applications/%s.app" % app) or os.path.exists(os.path.expanduser("~/Applications/%s.app" % app)):
                out[name] = True
        return out
    out = {}
    if shutil.which("firefox") or os.path.exists("/snap/bin/firefox"):
        out["Firefox"] = True
    if os.path.exists("/opt/google/chrome") or shutil.which("google-chrome"):
        out["Google Chrome"] = True
    if shutil.which("chromium") or shutil.which("chromium-browser") or os.path.exists("/snap/bin/chromium"):
        out["Chromium"] = True
    return out


def lock_status():
    """{browser: True/False} - is private browsing disabled by policy for each installed browser?"""
    inst = _installed()
    res = {}
    if WINDOWS:
        import winreg

        def val(path, name):
            try:
                k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path)
                v = winreg.QueryValueEx(k, name)[0]
                winreg.CloseKey(k)
                return v
            except OSError:
                return None
        checks = {"Firefox": (r"SOFTWARE\Policies\Mozilla\Firefox", "DisablePrivateBrowsing"),
                  "Google Chrome": (r"SOFTWARE\Policies\Google\Chrome", "IncognitoModeAvailability"),
                  "Edge": (r"SOFTWARE\Policies\Microsoft\Edge", "InPrivateModeAvailability")}
        for b in inst:
            res[b] = val(*checks[b]) == 1
        return res

    if MAC:
        import plistlib

        def plist(domain):
            try:
                with open("/Library/Managed Preferences/%s.plist" % domain, "rb") as f:
                    return plistlib.load(f)
            except Exception:
                return {}
        ffp = plist("org.mozilla.firefox")
        ff_json = "/Applications/Firefox.app/Contents/Resources/distribution/policies.json"
        try:
            ff_ok = bool(re.search(r'"DisablePrivateBrowsing"\s*:\s*true', open(ff_json).read()))
        except Exception:
            ff_ok = False
        checks = {"Firefox": ff_ok or (ffp.get("EnterprisePoliciesEnabled") is True and ffp.get("DisablePrivateBrowsing") is True),
                  "Google Chrome": plist("com.google.Chrome").get("IncognitoModeAvailability") == 1,
                  "Edge": plist("com.microsoft.Edge").get("InPrivateModeAvailability") == 1}
        for b in inst:
            res[b] = checks[b]
        return res

    def has(patterns, rx):
        for g in patterns:
            for f in glob.glob(g):
                try:
                    if re.search(rx, open(f).read()):
                        return True
                except Exception:
                    pass
        return False
    ff = ["/etc/firefox/policies/policies.json", "/usr/lib/firefox/distribution/policies.json",
          "/usr/lib/firefox-esr/distribution/policies.json"]
    if "Firefox" in inst:
        res["Firefox"] = has(ff, r'"DisablePrivateBrowsing"\s*:\s*true')
    if "Google Chrome" in inst:
        res["Google Chrome"] = has(["/etc/opt/chrome/policies/managed/*.json"], r'"IncognitoModeAvailability"\s*:\s*1')
    if "Chromium" in inst:
        res["Chromium"] = has(["/etc/chromium/policies/managed/*.json", "/etc/chromium-browser/policies/managed/*.json"],
                              r'"IncognitoModeAvailability"\s*:\s*1')
    return res


def safe_lock_status():
    try:
        return lock_status()
    except Exception:
        return {}


# --------------------------------------------------------------------------- single instance
_lock = None


def single_instance():
    global _lock
    try:
        if WINDOWS:
            import ctypes
            _lock = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\LabExamAgent")
            return ctypes.windll.kernel32.GetLastError() != 183          # ERROR_ALREADY_EXISTS
        import fcntl
        os.makedirs(DIR, exist_ok=True)
        _lock = open(os.path.join(DIR, "agent.lock"), "w")
        fcntl.flock(_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except (IOError, OSError):
        return False
    except Exception:
        return True


# --------------------------------------------------------------------------- network
def local_ip():
    try:
        host = SERVER.split("//", 1)[-1].split("/")[0].split(":")[0]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((host, 9))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return ""


IPV4_RX = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
MAC_RX = re.compile(r"(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f:-])")


def _usable_ip(ip):
    return not ip.startswith(("127.", "169.254.", "0.", "255."))


def _run(args):
    kw = {"creationflags": 0x08000000} if WINDOWS else {}          # no console window on Windows
    out = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, **kw).stdout
    return out.decode("utf-8", "replace") if not WINDOWS else out.decode("mbcs", "replace")


def _adapters():
    """[{iface, ip, mac}] for every IPv4 network adapter of this machine."""
    out = []
    if WINDOWS:
        # language-independent: split "ipconfig /all" into adapter blocks; take IPv4s (skipping masks,
        # gateways and DNS servers by keeping only addresses this machine actually owns) and the first MAC
        own = set()
        try:
            own = set(socket.gethostbyname_ex(socket.gethostname())[2])
        except Exception:
            pass
        text = _run(["ipconfig", "/all"])
        for block in re.split(r"\r?\n(?=\S)", text):
            lines = block.strip().splitlines()
            if not lines:
                continue
            mac = MAC_RX.search(block)
            for ip in IPV4_RX.findall(block):
                if ip in own and _usable_ip(ip):
                    out.append({"iface": lines[0].strip().rstrip(":"), "ip": ip,
                                "mac": mac.group(1).upper().replace("-", ":") if mac else ""})
        if not out:
            out = [{"iface": "", "ip": ip, "mac": ""} for ip in own if _usable_ip(ip)]
    elif MAC:
        for block in re.split(r"\n(?=\S)", _run(["ifconfig"])):
            name = block.split(":", 1)[0].strip()
            ether = re.search(r"\bether\s+([0-9a-fA-F:]{17})", block)
            for ip in re.findall(r"\binet\s+(\d+\.\d+\.\d+\.\d+)", block):
                if _usable_ip(ip):
                    out.append({"iface": name, "ip": ip, "mac": ether.group(1).upper() if ether else ""})
    else:
        text = _run(["ip", "-o", "-4", "addr", "show"]) if shutil.which("ip") else ""
        for name, ip in re.findall(r"^\d+:\s+(\S+)\s+inet\s+([\d.]+)/", text, re.M):
            if not _usable_ip(ip):
                continue
            mac = read_file("/sys/class/net/%s/address" % name.split("@")[0]).upper()
            out.append({"iface": name, "ip": ip, "mac": "" if mac == "00:00:00:00:00:00" else mac})
        if not out and shutil.which("hostname"):
            out = [{"iface": "", "ip": ip, "mac": ""} for ip in _run(["hostname", "-I"]).split()
                   if IPV4_RX.fullmatch(ip) and _usable_ip(ip)]
    return out[:12]


def net_info():
    """Identity of this machine on its own network: the adapter that reaches the faculty server."""
    primary = local_ip()
    try:
        adapters = _adapters()
    except Exception:
        adapters = []
    main = next((a for a in adapters if a["ip"] == primary), adapters[0] if adapters else {})
    mac = main.get("mac", "")
    if not mac:
        node = uuid.getnode()
        if not (node >> 40) & 1:                                    # a real (not random) hardware address
            mac = ":".join("%02X" % ((node >> s) & 0xFF) for s in range(40, -1, -8))
    return {"local_ip": primary or main.get("ip", ""), "mac": mac, "iface": main.get("iface", ""),
            "adapters": adapters}


def post(payload):
    data = json.dumps(payload).encode("utf-8")
    req = request.Request(SERVER + "/api/report", data=data, headers={"Content-Type": "application/json"})
    opener = request.build_opener(request.ProxyHandler({}))      # LAN: never use a proxy
    with opener.open(req, timeout=6) as r:
        return json.loads(r.read() or b"{}")


def self_uninstall():
    """Called when the faculty ends the exam: remove auto-start entries and files, then exit."""
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if WINDOWS:
        try:
            import winreg
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                               0, winreg.KEY_SET_VALUE)
            winreg.DeleteValue(k, "LabExam")
            winreg.CloseKey(k)
        except Exception:
            pass
        flags = 0x08000000 | 0x00000008                     # CREATE_NO_WINDOW | DETACHED_PROCESS
        subprocess.run(["schtasks", "/Delete", "/TN", "LabExam", "/F"], creationflags=0x08000000, **quiet)
        subprocess.Popen('cmd /c ping -n 5 127.0.0.1 >nul & rmdir /s /q "%s"' % DIR, creationflags=flags,
                         close_fds=True, **quiet)
        os._exit(0)
    if MAC:
        plist = os.path.join(HOME, "Library/LaunchAgents/%s.plist" % MAC_LABEL)
        try:
            os.remove(plist)
        except OSError:
            pass
        shutil.rmtree(DIR, ignore_errors=True)
        subprocess.Popen(["launchctl", "bootout", "gui/%d/%s" % (os.getuid(), MAC_LABEL)], **quiet)
        time.sleep(5)                                   # bootout stops this process
        os._exit(0)
    unit = os.path.join(HOME, ".config/systemd/user/labexam.service")
    under_systemd = bool(os.environ.get("INVOCATION_ID")) and os.path.exists(unit)
    if under_systemd:
        subprocess.run(["systemctl", "--user", "disable", "labexam.service"], **quiet)
        try:
            os.remove(unit)
        except OSError:
            pass
        subprocess.run(["systemctl", "--user", "daemon-reload"], **quiet)
    shutil.rmtree(DIR, ignore_errors=True)
    if under_systemd:
        subprocess.Popen(["systemctl", "--user", "stop", "labexam.service"], **quiet)
        time.sleep(5)
    os._exit(0)


# --------------------------------------------------------------------------- main loop
queue = []


def on_term(signum, frame):
    try:
        post({"id": AGENT_ID, "boot": BOOT, "hostname": socket.gethostname(), "user": getpass.getuser(),
              "events": [{"type": "stopping"}]})
    except Exception:
        pass
    os._exit(0)


def main():
    if not SERVER:
        print("usage: agent.py http://FACULTY_IP:PORT")
        sys.exit(1)
    if not single_instance():
        sys.exit(0)                                  # another copy is already running
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)  # survive closing the terminal
    signal.signal(signal.SIGTERM, on_term)
    sources, last_discover, interval = {}, 0, 3
    lock, last_lock, net = {}, 0, {}
    hostname, user, osname = socket.gethostname(), getpass.getuser(), os_label()
    while True:
        if time.time() - START > MAX_HOURS * 3600:
            os._exit(0)
        if time.time() - last_discover > 10:
            discover(sources)
            last_discover = time.time()
        for s in list(sources.values()):
            queue.extend(s.poll())
        del queue[:-2000]                             # cap buffer while server unreachable
        if time.time() - last_lock > 30:
            lock, last_lock = safe_lock_status(), time.time()
            net = net_info()
        browsers, titles = scan()
        payload = {"id": AGENT_ID, "boot": BOOT, "version": VERSION, "hostname": hostname, "user": user,
                   "roll": ROLL, "os": osname, "local_ip": local_ip(), "profiles": len(sources),
                   "net": net, "arch": platform.machine(), "python": platform.python_version(),
                   "agent_started": START,
                   "browsers": browsers, "titles": titles, "lock": lock, "issues": sorted(ISSUES),
                   "events": queue[:BATCH]}
        try:
            resp = post(payload)
            del queue[:len(payload["events"])]
            interval = max(1, min(30, int(resp.get("interval", 3))))
            if len(queue) > 0:
                interval = 1                          # backlog left: send the next batch quickly
            if resp.get("cmd") == "stop":
                self_uninstall()
        except Exception:
            pass                                      # server unreachable: keep buffering
        time.sleep(interval)


if __name__ == "__main__":
    main()
