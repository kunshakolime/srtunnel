import json
import logging
import os
import subprocess
import threading
from pathlib import Path
from urllib.parse import quote, urlencode

logger = logging.getLogger(__name__)

CONFIG_DIR = Path(os.environ.get("SRTUNNEL_CONFIG_DIR", "/root/.config/srtunnel"))
CONFIG_FILE = CONFIG_DIR / "xui.json"
_LOCK = threading.RLock()


class XuiError(RuntimeError):
    pass


class XuiLoginRequired(XuiError):
    pass


class XuiLoginFailed(XuiError):
    pass


class _AuthExpired(Exception):
    pass


def _panel_url():
    cfg_path = CONFIG_DIR / "config.yaml"
    url = ""
    try:
        import yaml
        raw = yaml.safe_load(cfg_path.read_text()) or {}
        panel = raw.get("xui_panel") or {}
        url = str(panel.get("url") or "").strip()
    except Exception as e:
        logger.warning("read xui_panel.url: %s", e)
    if not url:
        url = "http://127.0.0.1:57001/3x-ui/"
    return url.rstrip("/")


def _read_config():
    try:
        data = json.loads(CONFIG_FILE.read_text())
    except FileNotFoundError:
        return {}
    except Exception as e:
        logger.warning("read xui config: %s", e)
        return {}
    return data if isinstance(data, dict) else {}


def _write_config(data):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(CONFIG_DIR, 0o700)
    except OSError:
        pass
    tmp = CONFIG_FILE.with_name(CONFIG_FILE.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_FILE)


def _parse_response(raw):
    raw = raw.replace("\r\n", "\n")
    head, _, body = raw.partition("\n\n")
    status = 0
    headers = []
    for line in head.split("\n"):
        if line.startswith("HTTP/"):
            parts = line.split()
            try:
                status = int(parts[1])
            except (IndexError, ValueError):
                status = 0
            headers = []
        elif ":" in line:
            key, value = line.split(":", 1)
            headers.append((key.strip().lower(), value.strip()))
    cookies = [value for key, value in headers if key == "set-cookie"]
    data = None
    if body.strip():
        try:
            data = json.loads(body)
        except Exception:
            data = None
    return {"status": status, "cookies": cookies, "body": body, "json": data}


def _extract_cookie(set_cookies):
    pairs = {}
    for header in set_cookies:
        pair = header.split(";", 1)[0].strip()
        if "=" not in pair:
            continue
        name, value = pair.split("=", 1)
        name = name.strip()
        if name:
            pairs[name] = value.strip()
    return "; ".join(f"{name}={value}" for name, value in pairs.items())


def _curl(method, url, cookie=None, payload=None, csrf=None):
    cmd = ["curl", "-sS", "-k", "--max-time", "15", "-i", "-X", method, "-H", "Expect:"]
    if cookie:
        cmd += ["-H", f"Cookie: {cookie}"]
    if csrf:
        cmd += ["-H", f"X-CSRF-Token: {csrf}"]
    data = None
    if payload is not None:
        cmd += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
        data = json.dumps(payload)
    cmd.append(url)
    try:
        proc = subprocess.run(cmd, input=data, capture_output=True, text=True, timeout=20)
    except FileNotFoundError:
        raise XuiError("curl is not installed")
    except subprocess.TimeoutExpired:
        raise XuiError("3x-ui request timed out")
    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"curl exited with {proc.returncode}"
        raise XuiError(f"Cannot reach 3x-ui panel: {detail}")
    return _parse_response(proc.stdout)


def _get_csrf(cookie):
    r = _curl("GET", f"{_panel_url()}/csrf-token", cookie=cookie)
    data = r["json"]
    if r["status"] != 200 or not isinstance(data, dict) or not data.get("success"):
        raise XuiError(f"Failed to get 3x-ui CSRF token (HTTP {r['status']})")
    token = str(data.get("obj") or "").strip()
    if not token:
        raise XuiError("3x-ui returned an empty CSRF token")
    new_cookie = _extract_cookie(r["cookies"]) or cookie or ""
    if not new_cookie:
        raise XuiError("3x-ui did not return a session cookie")
    return new_cookie, token


def _login(username, password):
    csrf_cookie, csrf = _get_csrf(None)
    r = _curl(
        "POST",
        f"{_panel_url()}/login",
        cookie=csrf_cookie,
        csrf=csrf,
        payload={"username": username, "password": password},
    )
    data = r["json"]
    if not isinstance(data, dict):
        raise XuiError(f"3x-ui login failed (HTTP {r['status']})")
    if not data.get("success"):
        raise XuiLoginFailed(data.get("msg") or "Invalid 3x-ui username or password")
    cookie = _extract_cookie(r["cookies"]) or csrf_cookie
    if not cookie:
        raise XuiLoginFailed("3x-ui login succeeded but no session cookie was returned")
    return cookie


def _panel_request(path, method, cookie, payload=None):
    method = method.upper()
    req_cookie = cookie
    csrf = None
    if method not in ("GET", "HEAD", "OPTIONS", "TRACE"):
        req_cookie, csrf = _get_csrf(cookie)
    r = _curl(
        method,
        f"{_panel_url()}{path}",
        cookie=req_cookie,
        csrf=csrf,
        payload=payload,
    )
    status = r["status"]
    if status in (301, 302, 303, 307, 308, 401, 403, 404):
        raise _AuthExpired()
    if status != 200:
        raise XuiError(f"3x-ui returned HTTP {status}")
    data = r["json"]
    if data is None:
        body = (r["body"] or "").lower()
        if "<html" in body or "sign in" in body:
            raise _AuthExpired()
        raise XuiError("3x-ui returned an invalid response")
    if not isinstance(data, dict):
        raise XuiError("3x-ui returned an unexpected response")
    if data.get("success") is False:
        raise XuiError(data.get("msg") or "3x-ui request failed")
    return data


def _validate_session(cookie):
    try:
        return _panel_request("/panel/api/clients/list", "GET", cookie)
    except _AuthExpired:
        raise XuiLoginFailed("3x-ui login did not produce a valid session")


def _api(path, method="GET", payload=None):
    with _LOCK:
        cfg = _read_config()
        cookie = str(cfg.get("cookie") or "").strip()
        if cookie:
            try:
                return _panel_request(path, method, cookie, payload)
            except _AuthExpired:
                pass

        username = str(cfg.get("username") or "").strip()
        password = str(cfg.get("password") or "")
        if username and password:
            try:
                cookie = _login(username, password)
                validated = _validate_session(cookie)
            except XuiLoginFailed as e:
                raise XuiLoginRequired(str(e) or "3x-ui login required")
            cfg["username"] = username
            cfg["password"] = password
            cfg["cookie"] = cookie
            _write_config(cfg)
            if path == "/panel/api/clients/list" and method.upper() == "GET":
                return validated
            return _panel_request(path, method, cookie, payload)

        raise XuiLoginRequired("3x-ui login required")


def login_and_store(username, password):
    username = str(username or "").strip()
    password = str(password or "")
    if not username or not password:
        raise XuiLoginFailed("Username and password are required")
    with _LOCK:
        cookie = _login(username, password)
        _validate_session(cookie)
        _write_config({"username": username, "password": password, "cookie": cookie})


def get_clients():
    data = _api("/panel/api/clients/list")
    clients = data.get("obj") or []
    if not isinstance(clients, list):
        clients = []

    try:
        online_data = _api("/panel/api/clients/onlines", "POST")
        online = online_data.get("obj") or []
        if not isinstance(online, list):
            online = []
    except XuiLoginRequired:
        raise
    except XuiError as e:
        logger.warning("3x-ui onlines: %s", e)
        online = []

    inbounds = []
    try:
        ib_data = _api("/panel/api/inbounds/list/slim")
        for ib in ib_data.get("obj") or []:
            if not isinstance(ib, dict):
                continue
            inbounds.append({
                "id": ib.get("id"),
                "remark": ib.get("remark") or ib.get("tag") or str(ib.get("id")),
                "protocol": ib.get("protocol"),
                "port": ib.get("port"),
                "enable": bool(ib.get("enable")),
                "tag": ib.get("tag"),
            })
    except XuiLoginRequired:
        raise
    except XuiError as e:
        logger.warning("3x-ui inbounds: %s", e)

    return {"clients": clients, "online": online, "inbounds": inbounds}


def create_client(client, inbound_ids):
    if not client.get("email"):
        raise XuiError("Email is required")
    if not inbound_ids:
        raise XuiError("Select at least one inbound")
    return _api(
        "/panel/api/clients/add",
        "POST",
        {"client": client, "inboundIds": inbound_ids},
    ).get("obj")


def update_client(email, client):
    query = urlencode({"email": email})
    return _api(f"/panel/api/clients/update?{query}", "POST", client).get("obj")


def delete_client(email):
    query = urlencode({"email": email})
    return _api(f"/panel/api/clients/del?{query}", "POST").get("obj")


def set_client_enabled(email, enabled):
    return update_client(email, {"enable": bool(enabled)})


def reset_client_traffic(email):
    return _api(
        f"/panel/api/clients/resetTraffic/{quote(email, safe='')}",
        "POST",
    ).get("obj")


def update_client_inbounds(email, inbound_ids):
    desired = []
    for raw in inbound_ids or []:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value not in desired:
            desired.append(value)
    data = _api("/panel/api/clients/list")
    current = None
    for client in data.get("obj") or []:
        if isinstance(client, dict) and client.get("email") == email:
            current = []
            for raw in client.get("inboundIds") or []:
                try:
                    value = int(raw)
                except (TypeError, ValueError):
                    continue
                if value not in current:
                    current.append(value)
            break
    if current is None:
        raise XuiError("Client not found")
    to_add = [i for i in desired if i not in current]
    to_remove = [i for i in current if i not in desired]
    encoded = quote(email, safe="")
    if to_add:
        _api(f"/panel/api/clients/{encoded}/attach", "POST", {"inboundIds": to_add})
    if to_remove:
        _api(f"/panel/api/clients/{encoded}/detach", "POST", {"inboundIds": to_remove})
    return {"email": email, "inboundIds": desired}


def get_client_links(email):
    data = _api(f"/panel/api/clients/links/{quote(email, safe='')}")
    links = data.get("obj") or []
    return links if isinstance(links, list) else []


def _parse_settings(raw):
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
    return {}


def get_client_link_context(email):
    """Return client credential fields used to fill link templates."""
    email = str(email or "").strip()
    if not email:
        raise XuiError("Email is required")

    data = _api("/panel/api/clients/list")
    clients = data.get("obj") or []
    client = None
    if isinstance(clients, list):
        for item in clients:
            if isinstance(item, dict) and item.get("email") == email:
                client = item
                break
    if client is None:
        raise XuiError(f"Client not found: {email}")

    inbound_ids = []
    for raw in client.get("inboundIds") or []:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value not in inbound_ids:
            inbound_ids.append(value)

    fallback_uuid = str(client.get("uuid") or "").strip()
    if not fallback_uuid:
        raw_id = client.get("id")
        if isinstance(raw_id, str) and raw_id.strip() and not raw_id.strip().isdigit():
            fallback_uuid = raw_id.strip()
    fallback_password = str(client.get("password") or "").strip()
    fallback_auth = str(client.get("auth") or "").strip()

    uuid = ""
    password = ""
    auth = ""
    try:
        inbounds_data = _api("/panel/api/inbounds/list")
        inbounds = inbounds_data.get("obj") or []
    except XuiLoginRequired:
        raise
    except XuiError as e:
        logger.warning("3x-ui inbounds for link context: %s", e)
        inbounds = []

    if isinstance(inbounds, list):
        for ib in inbounds:
            if not isinstance(ib, dict):
                continue
            try:
                ib_id = int(ib.get("id"))
            except (TypeError, ValueError):
                ib_id = None
            if inbound_ids and ib_id not in inbound_ids:
                continue
            settings = _parse_settings(ib.get("settings"))
            for entry in settings.get("clients") or []:
                if not isinstance(entry, dict) or entry.get("email") != email:
                    continue
                if not uuid:
                    uuid = str(entry.get("id") or entry.get("uuid") or "").strip()
                if not password:
                    password = str(entry.get("password") or "").strip()
                if not auth:
                    auth = str(entry.get("auth") or "").strip()
                break
            if uuid and password:
                break

    return {
        "email": email,
        "uuid": uuid or fallback_uuid,
        "password": password or fallback_password,
        "auth": auth or fallback_auth,
        "flow": str(client.get("flow") or ""),
        "comment": str(client.get("comment") or ""),
        "sub_id": str(client.get("subId") or client.get("sub_id") or ""),
        "inbound_ids": inbound_ids,
    }
