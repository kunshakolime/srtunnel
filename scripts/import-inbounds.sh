#!/usr/bin/env bash
set -e

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INBOUNDS_DIR="${INBOUNDS_DIR:-$BASE_DIR/configs/inbounds}"
XUI_URL="${XUI_URL:-http://127.0.0.1:57001/3x-ui}"
XUI_USERNAME="${XUI_USERNAME:-root}"
XUI_PASSWORD="${XUI_PASSWORD:-iznotdesame}"

exec python3 - "$INBOUNDS_DIR" "$XUI_URL" "$XUI_USERNAME" "$XUI_PASSWORD" <<'PY'
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

inbounds_dir, base_url, username, password = sys.argv[1:5]
base_url = base_url.rstrip("/")
cookies = {}


def request(method, path, payload=None, csrf=None):
    data = None if payload is None else json.dumps(payload).encode()
    headers = {}
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if csrf:
        headers["X-CSRF-Token"] = csrf
    if payload is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            for header in resp.headers.get_all("Set-Cookie") or []:
                pair = header.split(";", 1)[0].strip()
                if "=" in pair:
                    key, value = pair.split("=", 1)
                    cookies[key] = value
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="ignore")
        sys.exit(f"{method} {path} failed: HTTP {e.code} {detail}")


def csrf_token():
    out = request("GET", "/csrf-token")
    if not out.get("success"):
        sys.exit(f"CSRF token failed: {out.get('msg', out)}")
    return out.get("obj")


def wait_ready(retries=30, delay=1):
    last_err = None
    for _ in range(retries):
        try:
            return csrf_token()
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = e
            time.sleep(delay)
    sys.exit(f"3x-ui panel did not become reachable at {base_url}: {last_err}")


res = request("POST", "/login", {"username": username, "password": password}, csrf=wait_ready())
if not res.get("success"):
    sys.exit(f"Login failed: {res.get('msg', res)}")

existing = request("GET", "/panel/api/inbounds/list")
existing_ports = {ib.get("port") for ib in (existing.get("obj") or [])}

for path in sorted(Path(inbounds_dir).glob("*.json")):
    ib = json.loads(path.read_text())
    port = ib.get("port")
    if port in existing_ports:
        print(f"skip {path.name} (port {port} already exists)")
        continue
    settings = ib.get("settings") or {}
    if ib.get("protocol") == "http":
        settings["accounts"] = [{"user": username, "pass": password}]
    payload = {
        "up": ib.get("up", 0),
        "down": ib.get("down", 0),
        "total": ib.get("total", 0),
        "remark": ib.get("remark", path.stem),
        "enable": ib.get("enable", True),
        "expiryTime": ib.get("expiryTime", 0),
        "listen": ib.get("listen", ""),
        "port": port,
        "protocol": ib.get("protocol"),
        "settings": json.dumps(settings),
        "streamSettings": json.dumps(ib.get("streamSettings") or {}),
        "sniffing": json.dumps(ib.get("sniffing") or {"enabled": False}),
    }
    out = request("POST", "/panel/api/inbounds/add", payload, csrf=csrf_token())
    if not out.get("success"):
        sys.exit(f"Failed to import {path.name}: {out.get('msg', out)}")
    print(f"imported {path.name} ({ib.get('remark')} :{port})")
PY
