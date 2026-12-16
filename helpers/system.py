"""
helpers/system.py

System/traffic/speedtest operations used by the CLI.
"""

from __future__ import annotations

import logging
import traceback

from helpers import monitor, ssh
from helpers.config import cfg

logger = logging.getLogger("srtunnel.system")


class SystemError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def get_system_info() -> dict:
    iface = cfg["IFACE"]
    try:
        info = monitor.system_info() or {}
    except Exception as e:
        logger.error("monitor.system_info() failed: %s", e)
        info = {}
    try:
        bw = monitor.bandwidth_usage(iface) or {}
    except Exception as e:
        logger.error("monitor.bandwidth_usage(%r) failed: %s", iface, e)
        bw = {}
    return {
        "ip":           monitor.public_ip(),
        "cpu":          info.get("cpu"),
        "ram_used":     info.get("ram_used"),
        "ram_total":    info.get("ram_total"),
        "ram_percent":  info.get("ram_percent"),
        "disk_used":    info.get("disk_used"),
        "disk_total":   info.get("disk_total"),
        "disk_percent": info.get("disk_percent"),
        "bandwidth":    bw,
        "connections":  monitor.total_connections(),
    }


def get_ports() -> list[dict]:
    return monitor.listening_ports()


def _account_status(username: str) -> dict:
    status, expires = ssh.get_account_info(username)
    return {
        "status": status,
        "expires": expires,
        "shell": ssh.get_shell(username) if status else None,
    }


def get_ssh_users() -> list[dict]:
    logged_in = monitor.logged_in_users()
    traffic = {t["username"]: t for t in monitor.all_user_traffic()}
    return [
        {
            "username":    username,
            "connections": count,
            "download":    traffic.get(username, {}).get("download", 0),
            "upload":      traffic.get(username, {}).get("upload", 0),
            "total":       traffic.get(username, {}).get("total", 0),
            **_account_status(username),
        }
        for username, count in logged_in.items()
    ]


def get_all_traffic() -> list[dict]:
    traffic = monitor.all_user_traffic()
    for entry in traffic:
        entry.update(_account_status(entry["username"]))
    return traffic


def run_speedtest() -> dict:
    from helpers import speedtest as st
    try:
        proc, progress_file = st.start()
        logger.info("Speedtest pid=%s progress_file=%s", getattr(proc, "pid", "?"), progress_file)
        proc.wait()
        stderr_out = proc.stderr.read() if proc.stderr else b""
        stdout_out = proc.stdout.read() if proc.stdout else b""
        logger.info("Speedtest exited: returncode=%s", proc.returncode)
        if stderr_out:
            logger.warning("Speedtest stderr: %s", stderr_out.decode(errors="replace").strip())
        result = st.parse_result(progress_file)
        st.cleanup(progress_file)
        if not result:
            logger.error("Speedtest parse_result=None returncode=%s stdout=%r stderr=%r",
                         proc.returncode, stdout_out, stderr_out)
            raise SystemError("Speed test failed — no result parsed", 500)
        logger.info("Speedtest complete: download=%s upload=%s", result.get("download"), result.get("upload"))
        return result
    except SystemError:
        raise
    except FileNotFoundError as e:
        raise SystemError(f"Speedtest binary not found: {e}", 500)
    except Exception as e:
        logger.error("Speedtest error: %s\n%s", e, traceback.format_exc())
        raise SystemError(f"Speedtest error: {type(e).__name__}: {e}", 500)
