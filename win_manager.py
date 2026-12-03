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
    else:
        body = {"ok": False, "error": f"Unknown action: {action}"}
    return {"id": req_id, "type": "response", "action": action, "body": body}

async def agent_loop():
    uri = f"ws://{SERVER_HOST}:{SERVER_PORT}"
    aid = agent_id()
    name = AGENT_NAME or socket.gethostname()
    print(f"Agent {name} -> {uri}")
    while True:
        try:
            async with websockets.connect(uri, ping_interval=20, ping_timeout=20, max_size=2*1024*1024) as ws:
                await ws.send(json.dumps({"type": "hello", "token": TOKEN, "agent_id": aid, "name": name, "os": platform.platform()}))
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Online")
                async for raw in ws:
                    try:
                        msg = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if msg.get("type") == "request":
                        await ws.send(json.dumps(handle_request(msg)))
                    elif msg.get("type") == "error":
                        print("Server:", msg.get("error"))
                        if "token" in (msg.get("error") or "").lower():
                            return
        except Exception as e:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Offline ({e}); retry in {RECONNECT_DELAY}s")
        await asyncio.sleep(RECONNECT_DELAY)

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
python -m pip install -q pyinstaller websockets psutil
echo Building agent_{safe}.exe ...
python -m PyInstaller --onefile --noconsole --name "agent_{safe}" ^
  --hidden-import=websockets --hidden-import=psutil ^
  "{agent_py.name}"
if exist dist\\agent_{safe}.exe (
  copy /Y dist\\agent_{safe}.exe .
  echo.
  echo SUCCESS: agent_{safe}.exe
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
  generate <name> [ip]     Create agent package for a PC
  help / quit
""")


async def interactive(host: str, port: int):
    global selected
    server = await websockets.serve(handler, host, port, max_size=2 * 1024 * 1024)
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
