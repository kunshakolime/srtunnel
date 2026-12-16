"""
helpers/xray.py

Xray/3x-ui client operations used by the CLI.
"""

from __future__ import annotations

from typing import Optional

from helpers import xui


class XrayValidationError(Exception):
    pass


def login_and_store(username: str, password: str) -> dict:
    if not username or not password:
        raise XrayValidationError("Username and password are required")
    xui.login_and_store(username, password)
    return {"status": "ok"}


def list_clients() -> list:
    return xui.get_clients()


def create_client(data: dict) -> dict:
    email = (data.get("email") or "").strip()
    if not email:
        raise XrayValidationError("Email is required")
    inbound_ids = data.get("inboundIds") or []
    if not inbound_ids:
        raise XrayValidationError("Select at least one inbound")
    payload = {k: v for k, v in data.items() if k != "inboundIds"}
    payload["email"] = email
    result = xui.create_client(payload, inbound_ids)
    return {"status": "created", "email": email, "result": result}


def update_client(email: str, data: dict) -> dict:
    payload = dict(data)
    if "email" in payload:
        payload["email"] = (payload["email"] or "").strip()
        if not payload["email"]:
            raise XrayValidationError("Email is required")
    result = xui.update_client(email, payload)
    return {"status": "updated", "email": email, "result": result}


def delete_client(email: str) -> dict:
    result = xui.delete_client(email)
    return {"status": "deleted", "email": email, "result": result}


def set_client_enabled(email: str, enabled: bool) -> dict:
    result = xui.set_client_enabled(email, enabled)
    return {
        "status": "enabled" if enabled else "disabled",
        "email": email,
        "result": result,
    }


def reset_client(email: str) -> dict:
    result = xui.reset_client_traffic(email)
    return {"status": "reset", "email": email, "result": result}


def update_client_inbounds(email: str, inbound_ids: list[int]) -> dict:
    result = xui.update_client_inbounds(email, inbound_ids)
    return {"status": "updated", "email": email, "result": result}


def get_client_links(email: str) -> list:
    return xui.get_client_links(email)
