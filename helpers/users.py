"""
helpers/users.py

Tunnel user lifecycle operations used by the CLI.
"""

from __future__ import annotations

import logging

from helpers import core, monitor, state

logger = logging.getLogger(__name__)


class UserError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class UserNotFound(UserError):
    def __init__(self, message: str = "User not found"):
        super().__init__(message, 404)


def list_users() -> list[dict]:
    users = core.get_users()
    logged_in = monitor.logged_in_users()
    traffic = {t["username"]: t for t in monitor.all_user_traffic()}
    for u in users:
        u["connections"] = logged_in.get(u["username"], 0)
        t = traffic.get(u["username"], {})
        u["download"] = t.get("download", 0)
        u["upload"] = t.get("upload", 0)
        u["total"] = t.get("total", 0)
    return users


def create_user(username: str, password: str | None = None, days: int | None = None,
                max_logins: int | None = None, services: list[str] | None = None) -> dict:
    days, max_logins, err = state.resolve_create_limits(days, max_logins)
    if err == "ssh_disabled":
        raise UserError("SSH Dropbear is not enabled", 403)
    if err == "max_users":
        raise UserError("Max user limit reached", 403)

    ok, password, expires, linux_ok, err = core.add_user(
        username, password, days, max_logins, services
    )
    if not ok:
        detail = {
            "password_exists":   "Password already in use",
            "username_exists":   "Username already exists in users file",
            "ssh_user_exists":   "SSH user already exists on system",
            "root_forbidden":    "Cannot create root user",
            "ssh_create_failed": "Failed to create SSH user",
            "invalid_input":     "Invalid username or password",
            "write_failed":      "Failed to write users file",
        }.get(err, "Failed to create user")
        raise UserError(detail)

    user_obj = core.get_user(username)
    if services and any(s in services for s in ("ssh", "zivpn")):
        core.sync()

    return {
        "username":   username,
        "password":   password,
        "expires":    expires[:10] if expires else None,
        "max_logins": max_logins,
        "services":   user_obj.get("services", []) if user_obj else [],
        "linux_ok":   linux_ok,
    }


def get_user(username: str) -> dict:
    u = core.get_user(username)
    if not u:
        raise UserNotFound()
    u["connections"] = monitor.user_connections(username)
    return u


def delete_user(username: str) -> dict:
    if not core.get_user(username):
        raise UserNotFound()
    core.delete_user(username)
    return {"status": "deleted"}


def change_password(username: str, password: str | None = None) -> dict:
    ok, old, new_or_err = core.change_password(username, password)
    if not ok:
        if new_or_err == "password_exists":
            detail = "Password already in use"
        elif new_or_err == "invalid_password":
            detail = "Invalid password"
        else:
            detail = "User not found"
        raise UserError(detail)
    return {"username": username, "old_password": old, "new_password": new_or_err}


def modify_expiry(username: str, days: int, extend: bool = False) -> dict:
    ok, new_exp = core.modify_expiry(username, days, extend=extend)
    if not ok:
        raise UserError("Failed to update expiry")
    return {"username": username, "expires": new_exp[:10] if new_exp else None}


def remove_expiry(username: str) -> dict:
    if not core.set_expiry(username, None):
        raise UserNotFound()
    return {"username": username, "expires": None}


def set_maxlogins(username: str, max_logins: int | None = None) -> dict:
    limit = None if (max_logins is None or max_logins == 0) else max_logins
    if not core.set_maxlogins(username, limit):
        raise UserNotFound()
    return {"username": username, "max_logins": limit}


def set_active(username: str, active: bool) -> dict:
    if not core.set_active(username, active):
        if not core.get_user(username):
            raise UserNotFound()
        raise UserError("Failed to update user status")
    return {"username": username, "status": "Active" if active else "Disabled"}


def set_services(username: str, services: list[str]) -> dict:
    if not core.set_services(username, services):
        raise UserNotFound()
    u = core.get_user(username)
    return {"username": username, "services": u.get("services", []) if u else []}


def backup_path():
    users_file = core.USERS_FILE
    if not users_file.exists():
        raise UserError("Users file not found", 404)
    return users_file


def backup_bytes() -> bytes:
    return backup_path().read_bytes()


def restore_users_text(text: str) -> dict:
    try:
        users = core.parse_users_text(text)
    except ValueError as e:
        raise UserError(f"Invalid users file: {e}")
    if not core.restore_users(users):
        raise UserError("Failed to write users file", 500)
    return {"status": "restored"}


def merge_users_text(text: str) -> dict:
    try:
        users = core.parse_users_text(text)
    except ValueError as e:
        raise UserError(f"Invalid users file: {e}")
    if not core.merge_users(users):
        raise UserError("Failed to write users file", 500)
    return {"status": "merged"}
