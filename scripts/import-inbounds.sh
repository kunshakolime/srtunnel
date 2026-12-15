#!/usr/bin/env bash
set -e

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INBOUNDS_DIR="${INBOUNDS_DIR:-$BASE_DIR/configs/inbounds}"
XUI_URL="${XUI_URL:-http://127.0.0.1:57001/3x-ui}"
XUI_USERNAME="${XUI_USERNAME:-root}"
XUI_PASSWORD="${XUI_PASSWORD:-iznotdesame}"

exec python3 - "$INBOUNDS_DIR" "$XUI_URL" "$XUI_USERNAME" "$XUI_PASSWORD" <<'PY'
import http.cookiejar
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

inbounds_dir, base_url, username, password = sys.argv[1:5]
base_url = base_url.rstrip("/")

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

login_data = urllib.parse.urlencode({"username": username, "password": password}).encode()
req = urllib.request.Request(f"{base_url}/login", data=login_data, method="POST")
with opener.open(req, timeout=10) as resp:
    res = json.loads(resp.read().decode())
if not res.get("success"):
    sys.exit(f"Login failed: {res.get('msg', res)}")

with opener.open(f"{base_url}/panel/api/inbounds/list", timeout=10) as resp:
    existing = json.loads(resp.read().decode())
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
    req = urllib.request.Request(
        f"{base_url}/panel/api/inbounds/add",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with opener.open(req, timeout=10) as resp:
        out = json.loads(resp.read().decode())
    if not out.get("success"):
        sys.exit(f"Failed to import {path.name}: {out.get('msg', out)}")
    print(f"imported {path.name} ({ib.get('remark')} :{port})")
PY
