"""
helpers/services.py

Operations over the srtunnel-managed systemd units, used by the CLI.
"""

from __future__ import annotations

import logging

from helpers import units

logger = logging.getLogger(__name__)


class ServiceError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _require(name: str):
    if name not in units.managed():
        raise ServiceError("service not found", 404)


def list_services() -> dict:
    out = []
    for name, st in units.states().items():
        out.append({
            "name": name,
            "status": "enable" if st["enabled"] else "disable",
            "running": st["active"] == "active",
        })
    return {"services": out}


def service_logs(name: str, lines: int = 20) -> dict:
    _require(name)
    return {"log": units.logs(name, lines)}


def spawn_services() -> dict:
    results = {}
    for name, st in units.states().items():
        if not st["enabled"]:
            continue
        if st["active"] == "active":
            results[name] = "already running"
            continue
        results[name] = "started" if units.start(name) else "failed"
    return {"results": results}


def start_service(name: str) -> dict:
    _require(name)
    if not units.start(name):
        raise ServiceError(f"Failed to start {name}")
    return {"service": name, "status": "started"}


def stop_service(name: str) -> dict:
    _require(name)
    if not units.stop(name):
        raise ServiceError(f"Failed to stop {name}")
    return {"service": name, "status": "stopped"}


def restart_service(name: str) -> dict:
    _require(name)
    if not units.restart(name):
        raise ServiceError(f"Failed to restart {name}")
    return {"service": name, "status": "restarted"}


def reload_service(name: str) -> dict:
    _require(name)
    if units.reload(name):
        action = "reloaded"
    elif units.restart(name):
        action = "restarted"
    else:
        raise ServiceError(f"Failed to reload {name}")
    return {"service": name, "action": action, "status": action}


def set_service_status(name: str, status: str) -> dict:
    _require(name)
    if status == "enable":
        ok = units.enable(name)
        units.sync_manager_enable(name, True)
    elif status == "disable":
        ok = units.disable(name)
        units.sync_manager_enable(name, False)
    else:
        raise ServiceError("status must be enable or disable")
    if not ok:
        raise ServiceError(f"Failed to set {name} {status}")
    return {"service": name, "status": status}


def get_service_unit(name: str) -> dict:
    _require(name)
    try:
        content = units.get_unit_content(name)
    except FileNotFoundError:
        raise ServiceError(f"Unit file for {name} not found", 404)
    return {"name": name, "unit": f"{name}.service", "content": content}


def update_service_unit(name: str, content: str, apply: bool = True) -> dict:
    _require(name)
    if not content.strip():
        raise ServiceError("Unit content cannot be empty")

    units.save_unit_content(name, content)

    reconciled = False
    if apply:
        try:
            from helpers import reconcile
            reconcile.run(only="units", force=True)
            reconciled = True
        except Exception as e:
            logger.error("Failed to reconcile unit %s: %s", name, e)
            raise ServiceError(f"Saved, but reconcile failed: {e}", 500)

    return {
        "service": name,
        "unit": f"{name}.service",
        "reconciled": reconciled,
        "status": "updated",
    }
