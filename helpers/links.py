"""
helpers/links.py

Share-link URI templates and the client context used to fill them.
"""

from __future__ import annotations

import json
import logging
import os
import re
import uuid
from pathlib import Path

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = Path(os.environ.get("SRTUNNEL_CONFIG_DIR", "/root/.config/srtunnel"))

DEFAULT_TEMPLATES_FILE = BASE_DIR / "configs" / "link_templates.json"
RUNTIME_TEMPLATES_FILE = CONFIG_DIR / "link_templates.json"


def _read_templates_file(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _active_data() -> dict:
    try:
        if RUNTIME_TEMPLATES_FILE.is_file():
            return _read_templates_file(RUNTIME_TEMPLATES_FILE)
    except Exception as e:
        logger.warning("Cannot read %s (%s); using default templates", RUNTIME_TEMPLATES_FILE, e)
    try:
        return _read_templates_file(DEFAULT_TEMPLATES_FILE)
    except Exception as e:
        logger.error("Cannot read default link templates: %s", e)
        return {}


def _write_runtime_data(data: dict) -> None:
    RUNTIME_TEMPLATES_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(RUNTIME_TEMPLATES_FILE.parent, 0o700)
    except OSError:
        pass
    tmp = RUNTIME_TEMPLATES_FILE.with_name(RUNTIME_TEMPLATES_FILE.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, RUNTIME_TEMPLATES_FILE)


def _read_default_data() -> dict:
    try:
        return _read_templates_file(DEFAULT_TEMPLATES_FILE)
    except Exception as e:
        logger.error("Cannot read default link templates: %s", e)
        return {}


def load_templates(kind: str = "xray") -> list[dict]:
    """Load templates from the runtime override if present, else the repo default."""
    data = _active_data()
    items = data.get(kind) or []
    if kind != "xray" and not items:
        # Runtime override files created before a template kind existed still
        # fall back to the tracked defaults for that kind.
        items = _read_default_data().get(kind) or []
    if not isinstance(items, list):
        return []
    return [
        item for item in items
        if isinstance(item, dict) and item.get("id") and item.get("template")
    ]


def _clean_port_list(value, fallback: list[str]) -> list[str]:
    if not isinstance(value, list):
        return list(fallback)
    ports = []
    for port in value:
        text = str(port).strip()
        if text and text not in ports:
            ports.append(text)
    return ports or list(fallback)


def load_port_options() -> dict:
    """Return nginx ports that actually route Xray/SSH traffic."""
    defaults = {"http": ["80"], "ssl": ["443", "9443"]}
    data = _active_data()
    ports = data.get("ports")
    if not isinstance(ports, dict):
        ports = _read_default_data().get("ports")
    if not isinstance(ports, dict):
        ports = {}
    default_ports = _read_default_data().get("ports")
    if not isinstance(default_ports, dict):
        default_ports = {}
    return {
        "http": _clean_port_list(ports.get("http"), _clean_port_list(default_ports.get("http"), defaults["http"])),
        "ssl": _clean_port_list(ports.get("ssl"), _clean_port_list(default_ports.get("ssl"), defaults["ssl"])),
    }


def _clean_defaults(value) -> dict:
    if not isinstance(value, dict):
        raise ValueError("Template defaults must be an object")
    clean = {}
    for key, val in value.items():
        name = str(key or "").strip()
        if not name or val is None:
            continue
        text = str(val)
        if text:
            clean[name] = text
    return clean


def save_template(payload: dict, kind: str = "xray") -> dict:
    """Add or update a custom template in the runtime template file."""
    if not isinstance(payload, dict):
        raise ValueError("Template must be a JSON object")

    items = load_templates(kind)
    tid = str(payload.get("id") or "").strip()
    existing = next((t for t in items if t.get("id") == tid), None) if tid else None

    if existing is not None:
        if not existing.get("custom"):
            raise ValueError("Built-in templates cannot be edited")
    elif tid:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", tid):
            raise ValueError("Template id may only contain letters, digits, dots, dashes and underscores")
    else:
        tid = "custom-" + uuid.uuid4().hex[:8]

    name = str(payload.get("name") or "").strip()
    template = str(payload.get("template") or "").strip()
    if not name:
        raise ValueError("Template name is required")
    if not template:
        raise ValueError("Template URI is required")

    item = {
        "id": tid,
        "name": name,
        "group": str(payload.get("group") or (existing or {}).get("group") or "direct"),
        "template": template,
        "defaults": _clean_defaults(payload.get("defaults") or {}),
        "custom": True,
    }
    ssl_template = str(payload.get("ssl_template") or "").strip()
    if ssl_template:
        item["ssl_template"] = ssl_template

    updated = []
    replaced = False
    for entry in items:
        if entry.get("id") == tid:
            updated.append(item)
            replaced = True
        else:
            updated.append(entry)
    if not replaced:
        updated.append(item)

    data = _active_data()
    data[kind] = updated
    _write_runtime_data(data)
    return {"template": item, "templates": updated}


def delete_template(template_id: str, kind: str = "xray") -> list[dict]:
    """Delete a custom template from the runtime template file."""
    tid = str(template_id or "").strip()
    if not tid:
        raise ValueError("Template id is required")

    items = load_templates(kind)
    target = next((t for t in items if t.get("id") == tid), None)
    if target is None:
        raise ValueError(f"Template not found: {tid}")
    if not target.get("custom"):
        raise ValueError("Built-in templates cannot be deleted")

    updated = [t for t in items if t.get("id") != tid]
    data = _active_data()
    data[kind] = updated
    _write_runtime_data(data)
    return updated


def configured_domain() -> str:
    try:
        from helpers import config
        return str(config.cfg.get("DOMAIN") or "").strip()
    except Exception:
        return ""


def get_xray_context(email: str) -> dict:
    from helpers import xui

    ctx = xui.get_client_link_context(email)
    ctx["configured_domain"] = configured_domain()
    ctx["templates"] = load_templates("xray")
    ctx["ports"] = load_port_options()
    return ctx


def get_ssh_context(username: str) -> dict:
    from helpers import users

    username = str(username or "").strip()
    user = users.get_user(username) if username else None
    user = user if isinstance(user, dict) else {}
    return {
        "username": user.get("username") or username,
        "password": user.get("password") or "",
        "configured_domain": configured_domain(),
        "templates": load_templates("ssh"),
        "ports": load_port_options(),
    }
