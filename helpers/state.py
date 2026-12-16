"""
helpers/state.py

Runtime state files kept under /root/.config/srtunnel/.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

CONFIG_DIR = Path(os.environ.get("SRTUNNEL_CONFIG_DIR", "/root/.config/srtunnel"))
SCOPE_FILE = CONFIG_DIR / "scope.json"


def _ensure_dir():
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(CONFIG_DIR, 0o700)
    except OSError:
        pass


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default
    except Exception:
        return default


def _write_json(path: Path, data):
    _ensure_dir()
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


# ── Scope ─────────────────────────────────────────────────────────────────────

def load_scope() -> dict:
    data = _read_json(SCOPE_FILE, {})
    return data if isinstance(data, dict) else {}


def save_scope(data: dict):
    _write_json(SCOPE_FILE, data)


def resolve_create_limits(days=None, max_logins=None):
    """Apply scope limits to new-user creation.

    Returns (days, max_logins, error). error is 'ssh_disabled', 'max_users',
    or None.
    """
    scope = load_scope()
    if not (scope.get("services") or {}).get("ssh_dropbear", True):
        return None, None, "ssh_disabled"

    if (max_users := scope.get("max_users")):
        from helpers import core
        if len(core.get_users()) >= max_users:
            return None, None, "max_users"

    days = days or scope.get("default_expiry")
    if days and (max_expiry := scope.get("max_expiry")):
        days = min(days, max_expiry)

    if (scope_max := scope.get("max_connections")):
        if not max_logins or max_logins > scope_max:
            max_logins = scope_max

    return days, max_logins, None

