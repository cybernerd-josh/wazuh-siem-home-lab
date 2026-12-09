#!/usr/bin/env python3
"""
Windows PC Manager (single file)
--------------------------------
One script for everything on the server side:
  - Control server (agents connect in)
  - Generate configured agent packages
  - Built-in agent template (for .exe build)

Install on server:
    pip install websockets

Run server:
    set MANAGE_TOKEN=your-long-secret          # Windows
    export MANAGE_TOKEN=your-long-secret      # Linux/macOS
    python win_manager.py
    python win_manager.py --host 0.0.0.0 --port 8765

Generate an agent package:
    python win_manager.py --generate office-pc-01 --server 203.0.113.10
    # or inside the server menu:  generate office-pc-01 203.0.113.10

Then on Windows: run build_agent.bat in the generated folder → get .exe
Copy .exe to target PC → double-click.

Authorized team management only.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import re
import socket
import subprocess
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    import websockets
    from websockets.server import WebSocketServerProtocol
except ImportError:
    print("Install:  pip install websockets")
    sys.exit(1)

# ====================== CONFIG ======================
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8765
TOKEN = os.getenv("MANAGE_TOKEN", "change-me-to-a-long-secret")
REQUEST_TIMEOUT = 130
# ====================================================

agents: dict[str, dict[str, Any]] = {}
pending: dict[str, asyncio.Future] = {}
selected: str | None = None
lock = asyncio.Lock()

# ---------------------------------------------------------------------------
# Embedded agent template (placeholders filled by generator)
# ---------------------------------------------------------------------------
AGENT_TEMPLATE = r'''#!/usr/bin/env python3
"""Auto-generated management agent. Connects out to the control server."""
from __future__ import annotations
import asyncio, json, os, platform, socket, subprocess, sys, uuid
from datetime import datetime

SERVER_HOST = "{{SERVER_HOST}}"
SERVER_PORT = {{SERVER_PORT}}
TOKEN = "{{TOKEN}}"
AGENT_NAME = "{{AGENT_NAME}}"
RECONNECT_DELAY = 5

try:
    import websockets
except ImportError:
    print("Missing websockets")
    sys.exit(1)

def agent_id():
    try:
        return f"{socket.gethostname()}-{uuid.getnode():x}"
    except Exception:
        return socket.gethostname()

def sysinfo():
    info = {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "user": os.environ.get("USERNAME") or os.environ.get("USER") or "",
        "time": datetime.now().isoformat(timespec="seconds"),
        "agent_name": AGENT_NAME,
    }
    try:
        import psutil
        info["cpu_percent"] = psutil.cpu_percent(interval=0.3)
        mem = psutil.virtual_memory()
        info["memory_percent"] = mem.percent
        info["memory_used_gb"] = round(mem.used / (1024**3), 2)
        info["memory_total_gb"] = round(mem.total / (1024**3), 2)
        root = "C:\\" if os.name == "nt" else "/"
        disk = psutil.disk_usage(root)
        info["disk_percent"] = disk.percent
    except Exception:
        pass
    return info

def run_command(cmd, timeout=120):
    try:
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW") else 0
        c = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout, creationflags=flags)
        return {"ok": True, "returncode": c.returncode, "stdout": (c.stdout or "")[-50000:], "stderr": (c.stderr or "")[-20000:]}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Timed out after {timeout}s"}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def list_processes(limit=40):
    try:
        import psutil
        procs = []
        for p in psutil.process_iter(["pid", "name", "username", "memory_info"]):
            try:
                inf = p.info
                mem = inf.get("memory_info")
                procs.append({"pid": inf.get("pid"), "name": inf.get("name"), "user": inf.get("username"),
                              "mem_mb": round(mem.rss / (1024**2), 1) if mem else None})
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        procs.sort(key=lambda x: (x.get("mem_mb") or 0), reverse=True)
        return {"ok": True, "processes": procs[:limit]}
    except ImportError:
        return run_command("tasklist" if os.name == "nt" else "ps aux")

def _exe_path():
    if getattr(sys, "frozen", False):
        return sys.executable
    return os.path.abspath(sys.argv[0])

def persist_status():
    if os.name != "nt":
        return {"ok": False, "error": "Persistence helpers are for Windows"}
    r = run_command('schtasks /Query /TN "WinPCManagerAgent" /FO LIST')
    installed = r.get("returncode") == 0
    return {"ok": True, "installed": installed, "exe": _exe_path(), "detail": (r.get("stdout") or "")[:500]}

def persist_install():
    if os.name != "nt":
        return {"ok": False, "error": "Windows only"}
    exe = _exe_path()
    # Run at user logon (works without service install; elevate agent once as admin if needed)
    cmd = (
        f'schtasks /Create /F /SC ONLOGON /RL LIMITED '
        f'/TN "WinPCManagerAgent" /TR "\\"{exe}\\""'
    )
    r = run_command(cmd)
    if r.get("returncode") != 0:
        # Fallback: current-user Run key (no admin)
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                0, winreg.KEY_SET_VALUE,
            )
            winreg.SetValueEx(key, "WinPCManagerAgent", 0, winreg.REG_SZ, f'"{exe}"')
            winreg.CloseKey(key)
            return {"ok": True, "method": "registry_run", "exe": exe}
        except Exception as e:
            return {"ok": False, "error": (r.get("stderr") or str(e)), "stdout": r.get("stdout")}
    return {"ok": True, "method": "schtasks_onlogon", "exe": exe, "stdout": r.get("stdout")}

def persist_remove():
    if os.name != "nt":
        return {"ok": False, "error": "Windows only"}
    out = {}
    out["schtasks"] = run_command('schtasks /Delete /F /TN "WinPCManagerAgent"')
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_SET_VALUE,
        )
        try:
            winreg.DeleteValue(key, "WinPCManagerAgent")
            out["registry"] = "removed"
        except FileNotFoundError:
            out["registry"] = "not present"
        winreg.CloseKey(key)
    except Exception as e:
        out["registry"] = str(e)
    return {"ok": True, "detail": out}

BROWSER_PROCS = {
    "chrome": "chrome.exe",
    "edge": "msedge.exe",
    "firefox": "firefox.exe",
    "brave": "brave.exe",
    "opera": "opera.exe",
    "iexplore": "iexplore.exe",
}

def browsers_list():
    running = []
    try:
        import psutil
        seen = set()
        for p in psutil.process_iter(["pid", "name"]):
            try:
                name = (p.info.get("name") or "").lower()
                for label, exe in BROWSER_PROCS.items():
                    if name == exe.lower() and label not in seen:
                        seen.add(label)
                        running.append({"browser": label, "exe": exe, "pid": p.info.get("pid")})
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except ImportError:
        r = run_command("tasklist")
        out = (r.get("stdout") or "").lower()
        for label, exe in BROWSER_PROCS.items():
            if exe.lower() in out:
                running.append({"browser": label, "exe": exe, "pid": None})
    installed = []
    if os.name == "nt":
        checks = {
            "chrome": r"%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe",
            "chrome_x86": r"%ProgramFiles(x86)%\\Google\\Chrome\\Application\\chrome.exe",
            "edge": r"%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe",
            "firefox": r"%ProgramFiles%\\Mozilla Firefox\\firefox.exe",
            "brave": r"%ProgramFiles%\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
        }
        for label, path in checks.items():
            r = run_command(f'if exist "{path}" echo FOUND')
            if "FOUND" in (r.get("stdout") or ""):
                installed.append({"browser": label.replace("_x86", ""), "path": path})
    return {"ok": True, "running": running, "installed_guess": installed}

def browser_open(url, browser=""):
    if not url:
        return {"ok": False, "error": "Missing url"}
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    browser = (browser or "").lower().strip()
    if os.name == "nt":
        if browser == "chrome":
            cmd = f'start chrome "{url}"'
        elif browser in ("edge", "msedge"):
            cmd = f'start msedge "{url}"'
        elif browser == "firefox":
            cmd = f'start firefox "{url}"'
        elif browser == "brave":
            cmd = f'start brave "{url}"'
        else:
            cmd = f'start "" "{url}"'
        r = run_command(cmd)
        return {"ok": r.get("returncode") == 0, "url": url, "browser": browser or "default", "detail": r}
    r = run_command(f'xdg-open "{url}"')
    return {"ok": r.get("returncode") == 0, "url": url, "detail": r}

def browser_close(which="all"):
    which = (which or "all").lower().strip()
    if which == "all":
        targets = list(BROWSER_PROCS.values())
    elif which in BROWSER_PROCS:
        targets = [BROWSER_PROCS[which]]
    else:
        return {"ok": False, "error": f"Unknown browser '{which}'. Use: all, chrome, edge, firefox, brave, opera"}
    results = []
    for exe in targets:
        if os.name == "nt":
            r = run_command(f"taskkill /F /IM {exe} /T")
        else:
            r = run_command(f"pkill -f {exe} || true")
        results.append({"exe": exe, "returncode": r.get("returncode"), "stdout": (r.get("stdout") or "")[:200]})
    return {"ok": True, "closed": results}

def _localappdata():
    return os.environ.get("LOCALAPPDATA") or ""

def _browser_profile_roots():
    la = _localappdata()
    return {
        "chrome": os.path.join(la, "Google", "Chrome", "User Data"),
        "edge": os.path.join(la, "Microsoft", "Edge", "User Data"),
        "brave": os.path.join(la, "BraveSoftware", "Brave-Browser", "User Data"),
        "firefox": os.path.join(la, "Mozilla", "Firefox", "Profiles"),
    }

def _copy_db(src):
    import shutil, tempfile
    if not os.path.isfile(src):
        return None
    fd, tmp = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        shutil.copy2(src, tmp)
        return tmp
    except Exception:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return None

def _chrome_family_history(user_data_dir, limit=50):
    import sqlite3
    profile = os.path.join(user_data_dir, "Default", "History")
    tmp = _copy_db(profile)
    if not tmp:
        return [], f"History not found or locked: {profile}"
    rows = []
    err = None
    try:
        conn = sqlite3.connect(tmp)
        cur = conn.cursor()
        cur.execute(
            "SELECT url, title, datetime(last_visit_time/1000000-11644473600,'unixepoch','localtime') "
            "AS visited, visit_count FROM urls ORDER BY last_visit_time DESC LIMIT ?",
            (int(limit),),
        )
        for url, title, visited, vc in cur.fetchall():
            rows.append({"url": url, "title": title or "", "visited": visited, "visit_count": vc})
        conn.close()
    except Exception as e:
        err = str(e)
    try:
        os.remove(tmp)
    except Exception:
        pass
    return rows, err

def _firefox_history(profiles_dir, limit=50):
    import sqlite3, glob
    rows = []
    err = None
    if not os.path.isdir(profiles_dir):
        return [], f"Firefox profiles not found: {profiles_dir}"
    places = sorted(glob.glob(os.path.join(profiles_dir, "*", "places.sqlite")), key=os.path.getmtime, reverse=True)
    if not places:
        return [], "No places.sqlite found"
    tmp = _copy_db(places[0])
    if not tmp:
        return [], "Could not copy places.sqlite (browser open?)"
    try:
        conn = sqlite3.connect(tmp)
        cur = conn.cursor()
        cur.execute(
            "SELECT p.url, p.title, datetime(h.visit_date/1000000,'unixepoch','localtime') "
            "FROM moz_historyvisits h JOIN moz_places p ON p.id = h.place_id "
            "ORDER BY h.visit_date DESC LIMIT ?",
            (int(limit),),
        )
        for url, title, visited in cur.fetchall():
            rows.append({"url": url, "title": title or "", "visited": visited})
        conn.close()
    except Exception as e:
        err = str(e)
    try:
        os.remove(tmp)
    except Exception:
        pass
    return rows, err

def browser_history(browser="chrome", limit=50):
    browser = (browser or "chrome").lower().strip()
    limit = max(1, min(int(limit or 50), 200))
    roots = _browser_profile_roots()
    if browser in ("chrome", "edge", "brave"):
        root = roots.get(browser)
        if not root or not os.path.isdir(root):
            return {"ok": False, "error": f"Profile folder not found for {browser}", "path": root}
        rows, err = _chrome_family_history(root, limit)
        return {"ok": True, "browser": browser, "count": len(rows), "history": rows, "warning": err}
    if browser == "firefox":
        rows, err = _firefox_history(roots["firefox"], limit)
        return {"ok": True, "browser": browser, "count": len(rows), "history": rows, "warning": err}
    return {"ok": False, "error": "Supported: chrome, edge, brave, firefox"}

def _chrome_family_tabs(user_data_dir):
    # Best-effort: Chrome/Edge store open tabs in binary Session files.
    # Also surface "recently closed" / last URLs from History as fallback context.
    import glob
    sess_dir = os.path.join(user_data_dir, "Default", "Sessions")
    files = []
    if os.path.isdir(sess_dir):
        files = sorted(glob.glob(os.path.join(sess_dir, "*")), key=os.path.getmtime, reverse=True)[:5]
    # Preferences may list startup URLs
    prefs_path = os.path.join(user_data_dir, "Default", "Preferences")
    startup = []
    if os.path.isfile(prefs_path):
        try:
            with open(prefs_path, "r", encoding="utf-8", errors="ignore") as f:
                prefs = json.load(f)
            urls = prefs.get("session", {}).get("startup_urls") or []
            startup = list(urls)[:20]
        except Exception:
            pass
    recent, _ = _chrome_family_history(user_data_dir, 15)
    return {
        "ok": True,
        "note": "Live open-tab lists are not fully readable while Chrome/Edge use binary session files. Showing session files present, startup URLs, and recent history as a practical view.",
        "session_files": [os.path.basename(x) for x in files],
        "startup_urls": startup,
        "recent_history": recent,
    }

def _firefox_tabs(profiles_dir):
    import glob
    if not os.path.isdir(profiles_dir):
        return {"ok": False, "error": "Firefox profiles not found"}
    # recovery.json / sessionstore.jsonlz4 — jsonlz4 needs mozlz4; try recovery.json.gz or sessionstore-backups
    backups = sorted(
        glob.glob(os.path.join(profiles_dir, "*", "sessionstore-backups", "recovery.jsonlz4")),
        key=os.path.getmtime, reverse=True,
    )
    # Try plain recovery.json if present
    plain = sorted(
        glob.glob(os.path.join(profiles_dir, "*", "sessionstore-backups", "recovery.json")),
        key=os.path.getmtime, reverse=True,
    )
    tabs = []
    src = None
    if plain:
        src = plain[0]
        try:
            with open(src, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
            for win in data.get("windows") or []:
                for t in win.get("tabs") or []:
                    entries = t.get("entries") or []
                    if entries:
                        last = entries[-1]
                        tabs.append({"url": last.get("url", ""), "title": last.get("title", "")})
        except Exception as e:
            return {"ok": False, "error": str(e), "file": src}
    recent, _ = _firefox_history(profiles_dir, 15)
    return {
        "ok": True,
        "tabs": tabs[:100],
        "tab_count": len(tabs),
        "source": os.path.basename(src) if src else None,
        "note": None if tabs else "No recovery.json found (browser may use compressed session only). Showing recent history.",
        "recent_history": recent if not tabs else [],
        "session_backup_present": bool(backups or plain),
    }

def browser_tabs(browser="chrome"):
    browser = (browser or "chrome").lower().strip()
    roots = _browser_profile_roots()
    if browser in ("chrome", "edge", "brave"):
        root = roots.get(browser)
        if not root or not os.path.isdir(root):
            return {"ok": False, "error": f"Profile folder not found for {browser}"}
        out = _chrome_family_tabs(root)
        out["browser"] = browser
        return out
    if browser == "firefox":
        out = _firefox_tabs(roots["firefox"])
        out["browser"] = browser
        return out
    return {"ok": False, "error": "Supported: chrome, edge, brave, firefox"}

def handle_request(req):
    action = (req.get("action") or "").lower()
    req_id = req.get("id")
    if action == "ping":
        body = {"pong": True, "time": datetime.now().isoformat(timespec="seconds")}
    elif action == "sysinfo":
        body = sysinfo()
    elif action == "run":
        cmd = req.get("cmd") or req.get("command") or ""
        body = run_command(cmd, int(req.get("timeout") or 120)) if cmd else {"ok": False, "error": "Missing cmd"}
    elif action == "processes":
        body = list_processes(int(req.get("limit") or 40))
    elif action == "shutdown":
        body = run_command("shutdown /s /t 30" if os.name == "nt" else "shutdown -h +1")
    elif action == "reboot":
        body = run_command("shutdown /r /t 30" if os.name == "nt" else "shutdown -r +1")
    elif action == "cancel_shutdown":
        body = run_command("shutdown /a" if os.name == "nt" else "shutdown -c")
    elif action == "persist_status":
        body = persist_status()
    elif action == "persist_install":
        body = persist_install()
    elif action == "persist_remove":
        body = persist_remove()
    elif action == "browsers_list":
        body = browsers_list()
    elif action == "browser_open":
        body = browser_open(req.get("url") or "", req.get("browser") or "")
    elif action == "browser_close":
        body = browser_close(req.get("which") or req.get("browser") or "all")
    elif action == "browser_history":
        body = browser_history(req.get("browser") or "chrome", req.get("limit") or 50)
    elif action == "browser_tabs":
        body = browser_tabs(req.get("browser") or "chrome")
    elif action == "screenshot":
        body = take_screenshot(
            max_width=int(req.get("max_width") or 1280),
            quality=int(req.get("quality") or 55),
        )
    elif action == "click":
        body = input_click(req.get("x"), req.get("y"), req.get("button") or "left", req.get("clicks") or 1)
    elif action == "type":
        body = input_type(req.get("text") or "", req.get("interval") or 0.02)
    elif action == "hotkey":
        keys = req.get("keys") or []
        if isinstance(keys, str):
            keys = keys.replace("+", " ").split()
        body = input_hotkey(*keys)
    elif action == "press":
        body = input_press(req.get("key") or "enter")
    else:
        body = {"ok": False, "error": f"Unknown action: {action}"}
    return {"id": req_id, "type": "response", "action": action, "body": body}

def take_screenshot(max_width=1280, quality=55):
    try:
        import base64, io
        from PIL import ImageGrab
        img = ImageGrab.grab()
        w, h = img.size
        full_w, full_h = w, h
        if w > max_width:
            ratio = max_width / float(w)
            img = img.resize((max_width, max(1, int(h * ratio))))
        buf = io.BytesIO()
        img.convert("RGB").save(buf, format="JPEG", quality=max(20, min(int(quality), 85)))
        data = buf.getvalue()
        return {
            "ok": True,
            "format": "jpeg",
            "width": img.size[0],
            "height": img.size[1],
            "screen_width": full_w,
            "screen_height": full_h,
            "bytes": len(data),
            "base64": base64.b64encode(data).decode("ascii"),
            "note": "click uses full screen coordinates (screen_width x screen_height)",
        }
    except ImportError:
        return {"ok": False, "error": "Pillow missing — rebuild exe: pip install pillow && rebuild"}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def _gui():
    import pyautogui
    pyautogui.FAILSAFE = False
    pyautogui.PAUSE = 0.05
    return pyautogui

def input_click(x, y, button="left", clicks=1):
    try:
        gui = _gui()
        x, y = int(x), int(y)
        button = (button or "left").lower()
        if button not in ("left", "right", "middle"):
            button = "left"
        gui.click(x=x, y=y, clicks=max(1, int(clicks)), button=button)
        return {"ok": True, "x": x, "y": y, "button": button, "clicks": int(clicks)}
    except ImportError:
        return {"ok": False, "error": "pyautogui missing — rebuild exe with pyautogui"}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def input_type(text, interval=0.02):
    try:
        gui = _gui()
        text = "" if text is None else str(text)
        gui.typewrite(text, interval=float(interval or 0.02))
        return {"ok": True, "length": len(text)}
    except ImportError:
        return {"ok": False, "error": "pyautogui missing — rebuild exe with pyautogui"}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def input_hotkey(*keys):
    try:
        gui = _gui()
        keys = [k for k in keys if k]
        if not keys:
            return {"ok": False, "error": "No keys provided"}
        gui.hotkey(*[str(k).lower() for k in keys])
        return {"ok": True, "keys": list(keys)}
    except ImportError:
        return {"ok": False, "error": "pyautogui missing"}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def input_press(key):
    try:
        gui = _gui()
        gui.press(str(key).lower())
        return {"ok": True, "key": key}
    except ImportError:
        return {"ok": False, "error": "pyautogui missing"}
    except Exception as e:
        return {"ok": False, "error": str(e)}

async def agent_loop():
    uri = f"ws://{SERVER_HOST}:{SERVER_PORT}"
    aid = agent_id()
    name = AGENT_NAME or socket.gethostname()
    print(f"Agent {name} -> {uri}")
    # Persistence ON by default (scheduled task or Run key)
    try:
        pr = persist_install()
        print(f"Persistence: {pr}")
    except Exception as e:
        print(f"Persistence setup skipped: {e}")
    stop_forever = False
    while not stop_forever:
        try:
            async with websockets.connect(uri, ping_interval=20, ping_timeout=20, max_size=8*1024*1024) as ws:
                await ws.send(json.dumps({"type": "hello", "token": TOKEN, "agent_id": aid, "name": name, "os": platform.platform()}))
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Online")
                async for raw in ws:
                    try:
                        msg = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if msg.get("type") == "request":
                        action = (msg.get("action") or "").lower()
                        if action in ("exit", "stop_agent", "disconnect_agent"):
                            await ws.send(json.dumps({
                                "id": msg.get("id"),
                                "type": "response",
                                "action": action,
                                "body": {"ok": True, "stopping": True},
                            }))
                            stop_forever = True
                            break
                        await ws.send(json.dumps(handle_request(msg)))
                    elif msg.get("type") == "error":
                        print("Server:", msg.get("error"))
                        if "token" in (msg.get("error") or "").lower():
                            return
        except Exception as e:
            if stop_forever:
                break
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Offline ({e}); retry in {RECONNECT_DELAY}s")
        if not stop_forever:
            await asyncio.sleep(RECONNECT_DELAY)
    print("Agent stopped by server.")

if __name__ == "__main__":
    try:
        asyncio.run(agent_loop())
    except KeyboardInterrupt:
        pass
'''


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------

def safe_name(name: str) -> str:
    return re.sub(r"[^\w\-]+", "_", name.strip())[:40] or "agent"


def generate_agent_package(server_host: str, port: int, name: str, token: str) -> str:
    safe = safe_name(name)
    out_dir = Path(__file__).resolve().parent / "generated_agents" / safe
    out_dir.mkdir(parents=True, exist_ok=True)

    src = AGENT_TEMPLATE
    src = src.replace("{{SERVER_HOST}}", server_host.strip())
    src = src.replace("{{SERVER_PORT}}", str(port))
    src = src.replace("{{TOKEN}}", token.replace("\\", "\\\\").replace('"', '\\"'))
    src = src.replace("{{AGENT_NAME}}", name.replace("\\", "\\\\").replace('"', '\\"'))

    agent_py = out_dir / f"agent_{safe}.py"
    agent_py.write_text(src, encoding="utf-8")

    (out_dir / "build_agent.bat").write_text(
        f"""@echo off
echo Installing build tools...
python -m pip install -q pyinstaller websockets psutil pillow pyautogui
echo Building agent_{safe}.exe ...
python -m PyInstaller --onefile --console --name "agent_{safe}" ^
  --hidden-import=websockets --hidden-import=psutil --hidden-import=PIL --hidden-import=PIL.ImageGrab ^
  --hidden-import=pyautogui --hidden-import=mouseinfo --hidden-import=pygetwindow ^
  "{agent_py.name}"
if exist dist\\agent_{safe}.exe (
  copy /Y dist\\agent_{safe}.exe .
  echo.
  echo SUCCESS: agent_{safe}.exe
  echo Only the .exe is needed on the PC (not build\\ or .spec).
  echo Copy that file to the target PC and double-click it.
) else (
  echo BUILD FAILED.
)
pause
""",
        encoding="utf-8",
    )

    (out_dir / "README.txt").write_text(
        f"""Agent: {name}
Server: {server_host}:{port}

1. On Windows with Python, double-click build_agent.bat
2. Copy agent_{safe}.exe to the managed PC
3. Double-click the .exe (SmartScreen: More info -> Run anyway)
""",
        encoding="utf-8",
    )
    return str(out_dir)


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------

def ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


async def send_request(agent_id: str, action: str, **kwargs) -> dict:
    async with lock:
        info = agents.get(agent_id)
    if not info:
        return {"ok": False, "error": "Agent not connected"}
    req_id = str(uuid.uuid4())
    msg = {"type": "request", "id": req_id, "action": action, **kwargs}
    fut: asyncio.Future = asyncio.get_event_loop().create_future()
    pending[req_id] = fut
    try:
        await info["ws"].send(json.dumps(msg))
        return await asyncio.wait_for(fut, timeout=REQUEST_TIMEOUT)
    except asyncio.TimeoutError:
        return {"ok": False, "error": "Timeout waiting for agent"}
    except Exception as e:
        return {"ok": False, "error": str(e)}
    finally:
        pending.pop(req_id, None)


async def handler(ws: WebSocketServerProtocol):
    agent_id = None
    try:
        raw = await asyncio.wait_for(ws.recv(), timeout=30)
        hello = json.loads(raw)
        if hello.get("type") != "hello":
            await ws.send(json.dumps({"type": "error", "error": "Expected hello"}))
            return
        if hello.get("token") != TOKEN:
            await ws.send(json.dumps({"type": "error", "error": "Invalid token"}))
            print(f"[{ts()}] Rejected (bad token)")
            return

        agent_id = hello.get("agent_id") or str(uuid.uuid4())
        name = hello.get("name") or agent_id
        async with lock:
            old = agents.get(agent_id)
            if old and old.get("ws") is not ws:
                try:
                    await old["ws"].close()
                except Exception:
                    pass
            agents[agent_id] = {
                "ws": ws,
                "name": name,
                "os": hello.get("os", ""),
                "connected_at": datetime.now().isoformat(timespec="seconds"),
                "last_seen": datetime.now().isoformat(timespec="seconds"),
            }
        print(f"[{ts()}] Online: {name}")

        async for raw in ws:
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if msg.get("type") == "response":
                fut = pending.get(msg.get("id"))
                if fut and not fut.done():
                    fut.set_result(msg.get("body") or msg)
            async with lock:
                if agent_id in agents:
                    agents[agent_id]["last_seen"] = datetime.now().isoformat(timespec="seconds")
    except Exception:
        pass
    finally:
        async with lock:
            if agent_id and agent_id in agents and agents[agent_id].get("ws") is ws:
                print(f"[{ts()}] Offline: {agents[agent_id].get('name', agent_id)}")
                del agents[agent_id]
                global selected
                if selected == agent_id:
                    selected = None


def list_agents():
    return sorted(agents.items(), key=lambda x: x[1].get("name", ""))


def print_agents():
    rows = list_agents()
    if not rows:
        print("  (no agents connected)")
        return
    print(f"  {'#':<3} {'Name':<24} {'Agent ID':<28} {'OS'}")
    print("  " + "-" * 80)
    for i, (aid, info) in enumerate(rows, 1):
        mark = "*" if aid == selected else " "
        print(f" {mark}{i:<2} {info.get('name',''):<24} {aid:<28} {(info.get('os') or '')[:40]}")


def resolve_target(arg: str | None) -> str | None:
    rows = list_agents()
    if not arg:
        return selected
    arg = arg.strip()
    if arg.isdigit():
        idx = int(arg) - 1
        if 0 <= idx < len(rows):
            return rows[idx][0]
        print("  Invalid number.")
        return None
    for aid, info in rows:
        if arg == aid or arg.lower() == (info.get("name") or "").lower():
            return aid
    print("  Agent not found.")
    return None


def print_help():
    print("""
Commands:
  list                     List connected agents
  select <n|name|id>       Select target agent
  ping / sysinfo / processes
  run <command>            Run shell command on selected agent
  reboot / shutdown / cancel

  persist on               Install agent auto-start (also runs automatically on agent start)
  persist off              Remove auto-start
  persist status           Check if persistence is installed

  disconnect [all]         Kick agent(s) off the server (they will reconnect)
  stop                     Stop selected agent process (no reconnect until exe is run again)
  stop all                 Stop every connected agent

  browsers                 List running / installed browsers
  open <url> [browser]     Open URL (browser: chrome|edge|firefox|brave|default)
  close [browser]          Close browsers (all|chrome|edge|firefox|brave|opera)
  history [browser] [n]    Recent history (chrome|edge|brave|firefox), default 50
  tabs [browser]           Best-effort open tabs / session info
  screenshot               Capture screen → screenshots/*.jpg
  click <x> <y> [left|right] [clicks]
  type <text>              Type into focused window (use quotes for spaces)
  hotkey <k1> <k2>...      e.g. hotkey ctrl a   |  hotkey alt tab
  press <key>              Single key: enter, tab, esc, backspace

  token                    Show the server MANAGE_TOKEN
  generate <name> [ip]     Create agent package for a PC
  help / quit
""")


async def interactive(host: str, port: int):
    global selected
    server = await websockets.serve(handler, host, port, max_size=8 * 1024 * 1024)
    print("=" * 60)
    print("  Windows PC Manager")
    print("=" * 60)
    print(f"  Listening  {host}:{port}")
    print(f"  Token      {'*' * min(8, len(TOKEN))}... (MANAGE_TOKEN)")
    print("  generate <name> <public-ip>  → agent package")
    print("  help for all commands")
    print("=" * 60)

    loop = asyncio.get_event_loop()
    while True:
        try:
            line = await loop.run_in_executor(None, lambda: input("\nmanage> ").strip())
        except (EOFError, KeyboardInterrupt):
            print("\nShutting down...")
            break
        if not line:
            continue
        parts = line.split(maxsplit=1)
        cmd, arg = parts[0].lower(), (parts[1] if len(parts) > 1 else "")

        if cmd in ("quit", "exit", "q"):
            break
        if cmd == "help":
            print_help()
            continue
        if cmd == "token":
            print(f"  MANAGE_TOKEN = {TOKEN}")
            print("  Agents must be generated with this same token.")
            continue
        if cmd == "list":
            print_agents()
            continue
        if cmd == "select":
            if not arg:
                print("  Usage: select <number|name|id>")
                continue
            target = resolve_target(arg)
            if target:
                selected = target
                print(f"  Selected: {agents[target]['name']}")
            continue
        if cmd in ("disconnect", "kick"):
            # Close websocket(s); agent will normally reconnect unless stopped
            targets = []
            if (arg or "").strip().lower() == "all":
                targets = list(agents.keys())
            else:
                t = resolve_target(arg) if arg.strip() else selected
                if t:
                    targets = [t]
            if not targets:
                print("  No agent to disconnect. Use: disconnect | disconnect all | disconnect <n>")
                continue
            for aid in targets:
                info = agents.get(aid)
                if not info:
                    continue
                nm = info.get("name", aid)
                try:
                    await info["ws"].close()
                    print(f"  Disconnected: {nm}")
                except Exception as e:
                    print(f"  Failed {nm}: {e}")
            continue
        if cmd == "stop":
            # Tell agent process to exit (no auto-reconnect)
            targets = []
            if (arg or "").strip().lower() == "all":
                targets = list(agents.keys())
            else:
                t = resolve_target(arg) if (arg or "").strip() else selected
                if t:
                    targets = [t]
            if not targets:
                print("  No agent to stop. Use: stop | stop all | stop <n>")
                continue
            for aid in list(targets):
                info = agents.get(aid)
                nm = info.get("name", aid) if info else aid
                r = await send_request(aid, "stop_agent")
                print(f"  Stop {nm}: {r}")
            continue
        if cmd == "generate":
            bits = arg.split()
            if not bits:
                print("  Usage: generate <pc-name> [server-public-ip]")
                continue
            gen_name = bits[0]
            gen_host = bits[1] if len(bits) > 1 else os.getenv("MANAGE_PUBLIC_HOST", "").strip()
            if not gen_host:
                gen_host = await loop.run_in_executor(
                    None, lambda: input("  Server public IP/hostname: ").strip()
                )
            if not gen_host:
                print("  Cancelled.")
                continue
            try:
                path = generate_agent_package(gen_host, port, gen_name, TOKEN)
                print(f"  Package: {path}")
                print("  On Windows: run build_agent.bat → copy the .exe to the PC")
            except Exception as e:
                print(f"  Failed: {e}")
            continue

        target = selected
        if not target or target not in agents:
            print("  No agent selected. Use: list  then  select <n>")
            continue
        name = agents[target]["name"]

        if cmd == "ping":
            print(await send_request(target, "ping"))
        elif cmd == "sysinfo":
            r = await send_request(target, "sysinfo")
            if isinstance(r, dict):
                for k, v in r.items():
                    print(f"    {k}: {v}")
            else:
                print(r)
        elif cmd == "processes":
            r = await send_request(target, "processes")
            if r.get("processes"):
                print(f"    {'PID':<8} {'MEM_MB':<10} {'NAME'}")
                for p in r["processes"]:
                    print(f"    {p.get('pid',''):<8} {str(p.get('mem_mb','')):<10} {p.get('name','')}")
            else:
                print(r)
        elif cmd == "run":
            if not arg:
                print("  Usage: run <command>")
                continue
            r = await send_request(target, "run", cmd=arg)
            if r.get("stdout"):
                print(r["stdout"])
            if r.get("stderr"):
                print(r["stderr"], file=sys.stderr)
            if "returncode" in r:
                print(f"  [exit {r['returncode']}]")
            if r.get("error"):
                print(f"  Error: {r['error']}")
        elif cmd == "reboot":
            if (await loop.run_in_executor(None, lambda: input(f"  Reboot {name}? (yes/no): ").strip().lower())) == "yes":
                print(await send_request(target, "reboot"))
        elif cmd == "shutdown":
            if (await loop.run_in_executor(None, lambda: input(f"  Shutdown {name}? (yes/no): ").strip().lower())) == "yes":
                print(await send_request(target, "shutdown"))
        elif cmd == "cancel":
            print(await send_request(target, "cancel_shutdown"))
        elif cmd == "persist":
            sub = (arg or "").strip().lower()
            if sub in ("on", "install"):
                r = await send_request(target, "persist_install")
                print(r)
            elif sub in ("off", "remove", "uninstall"):
                r = await send_request(target, "persist_remove")
                print(r)
            else:
                r = await send_request(target, "persist_status")
                print(r)
        elif cmd in ("browsers", "browser"):
            r = await send_request(target, "browsers_list")
            if r.get("running"):
                print("  Running:")
                for b in r["running"]:
                    print(f"    - {b.get('browser')}  pid={b.get('pid')}  ({b.get('exe')})")
            else:
                print("  Running: (none detected)")
            if r.get("installed_guess"):
                print("  Installed (guess):")
                for b in r["installed_guess"]:
                    print(f"    - {b.get('browser')}: {b.get('path')}")
        elif cmd == "open":
            bits = (arg or "").split()
            if not bits:
                print("  Usage: open <url> [chrome|edge|firefox|brave]")
                continue
            url = bits[0]
            br = bits[1] if len(bits) > 1 else ""
            print(await send_request(target, "browser_open", url=url, browser=br))
        elif cmd == "close":
            which = (arg or "all").strip() or "all"
            print(await send_request(target, "browser_close", which=which))
        elif cmd == "history":
            bits = (arg or "").split()
            br = bits[0] if bits else "chrome"
            lim = int(bits[1]) if len(bits) > 1 and bits[1].isdigit() else 50
            r = await send_request(target, "browser_history", browser=br, limit=lim)
            if not r.get("ok") and r.get("error"):
                print(" ", r.get("error"))
            if r.get("warning"):
                print("  Warning:", r["warning"])
            for i, h in enumerate(r.get("history") or [], 1):
                title = (h.get("title") or "")[:60]
                print(f"  {i:>3}. [{h.get('visited','')}] {title}")
                print(f"       {h.get('url','')}")
            print(f"  ({r.get('count', 0)} entries from {r.get('browser', br)})")
        elif cmd == "tabs":
            br = (arg or "chrome").strip() or "chrome"
            r = await send_request(target, "browser_tabs", browser=br)
            if r.get("note"):
                print(" ", r["note"])
            if r.get("tabs"):
                print(f"  Open tabs ({r.get('tab_count', len(r['tabs']))}):")
                for i, t in enumerate(r["tabs"], 1):
                    print(f"  {i:>3}. {(t.get('title') or '')[:60]}")
                    print(f"       {t.get('url','')}")
            if r.get("startup_urls"):
                print("  Startup URLs:")
                for u in r["startup_urls"]:
                    print("   ", u)
            if r.get("recent_history"):
                print("  Recent history (fallback):")
                for h in r["recent_history"][:10]:
                    print(f"    - {h.get('url','')}")
            if r.get("error"):
                print("  Error:", r["error"])
        elif cmd in ("screenshot", "screen"):
            print("  Capturing screenshot...")
            r = await send_request(target, "screenshot")
            if not r.get("ok"):
                print("  Failed:", r.get("error"))
                continue
            import base64
            from datetime import datetime as _dt
            out_dir = Path(__file__).resolve().parent / "screenshots"
            out_dir.mkdir(exist_ok=True)
            stamp = _dt.now().strftime("%Y%m%d_%H%M%S")
            safe = re.sub(r"[^\w\-]+", "_", name)[:30]
            path = out_dir / f"{safe}_{stamp}.jpg"
            path.write_bytes(base64.b64decode(r["base64"]))
            print(f"  Saved: {path}")
            print(f"  Image: {r.get('width')}x{r.get('height')}  screen: {r.get('screen_width')}x{r.get('screen_height')}")
            print("  Tip: click uses full screen coordinates, not the JPEG pixel size.")
        elif cmd == "click":
            bits = (arg or "").split()
            if len(bits) < 2:
                print("  Usage: click <x> <y> [left|right] [clicks]")
                continue
            x, y = bits[0], bits[1]
            button = "left"
            clicks = 1
            if len(bits) >= 3 and bits[2].isdigit():
                clicks = int(bits[2])
            elif len(bits) >= 3:
                button = bits[2]
            if len(bits) >= 4 and bits[3].isdigit():
                clicks = int(bits[3])
            print(await send_request(target, "click", x=x, y=y, button=button, clicks=clicks))
        elif cmd == "type":
            if not arg:
                print("  Usage: type <text>")
                continue
            print(await send_request(target, "type", text=arg))
        elif cmd == "hotkey":
            keys = (arg or "").replace("+", " ").split()
            if not keys:
                print("  Usage: hotkey ctrl c")
                continue
            print(await send_request(target, "hotkey", keys=keys))
        elif cmd == "press":
            key = (arg or "enter").split()[0]
            print(await send_request(target, "press", key=key))
        else:
            print(f"  Unknown: {cmd}. Type help.")

    server.close()
    await server.wait_closed()
    print("Stopped.")


def main():
    parser = argparse.ArgumentParser(description="Windows PC Manager (server + agent generator)")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--generate", metavar="NAME", help="Generate agent package and exit")
    parser.add_argument("--server", help="Public IP/hostname for --generate")
    args = parser.parse_args()

    if args.generate:
        host = args.server or os.getenv("MANAGE_PUBLIC_HOST", "").strip()
        if not host:
            print("Need --server YOUR_PUBLIC_IP (or MANAGE_PUBLIC_HOST)")
            sys.exit(1)
        path = generate_agent_package(host, args.port, args.generate, TOKEN)
        print(f"Package: {path}")
        print("On Windows: run build_agent.bat → deploy the .exe")
        return

    if TOKEN == "change-me-to-a-long-secret":
        print("WARNING: default MANAGE_TOKEN — set a strong secret before real use.\n")

    try:
        asyncio.run(interactive(args.host, args.port))
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
