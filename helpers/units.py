"""
helpers/units.py

The set of systemd units srtunnel owns (everything in configs/units/) and
their current state. One source of truth for the CLI.
"""

import logging
import os
import re
import subprocess
from pathlib import Path

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
UNIT_DIR = BASE_DIR / "configs" / "units"
CONFIG_DIR = Path(os.environ.get("SRTUNNEL_CONFIG_DIR", "/root/.config/srtunnel"))

_PROPS = ("Id", "ActiveState", "UnitFileState", "MainPID")


def managed() -> list[str]:
    return [p.stem for p in sorted(UNIT_DIR.glob("*.service"))]


def unit_path(name: str) -> Path:
    return UNIT_DIR / f"{name}.service"


def get_unit_content(name: str) -> str:
    p = unit_path(name)
    if not p.is_file():
        raise FileNotFoundError(f"Unit template not found: {name}.service")
    return p.read_text()


def save_unit_content(name: str, content: str) -> None:
    p = unit_path(name)
    p.write_text(content if content.endswith("\n") else content + "\n")


def states(names: list[str] | None = None) -> dict[str, dict]:
    """State for many units in one `systemctl show` call.

    The dashboard polls this every few seconds; one subprocess instead of
    three per unit matters on a Pi.
    """
    names = list(names if names is not None else managed())
    out = {
        n: {"name": n, "unit": f"{n}.service", "active": "unknown",
            "enabled": False, "pid": 0}
        for n in names
    }
    if not names:
        return out

    cmd = ["systemctl", "show", *(f"--property={p}" for p in _PROPS),
           *(f"{n}.service" for n in names)]
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return out

    for block in re.split(r"\n\s*\n", r.stdout.strip()):
        props = {}
        for line in block.splitlines():
            k, _, v = line.partition("=")
            if k and v:
                props[k] = v
        name = props.get("Id", "").removesuffix(".service")
        if not name or name not in out:
            continue
        rec = out[name]
        rec["active"] = props.get("ActiveState", "unknown")
        rec["enabled"] = props.get("UnitFileState") in ("enabled", "enabled-runtime")
        try:
            rec["pid"] = int(props.get("MainPID", 0))
        except ValueError:
            rec["pid"] = 0
    return out


def state(name: str) -> dict:
    return states([name])[name]


def sync_manager_enable(name: str, enable: bool) -> None:
    """Keep config.yaml manager.enable in sync when a managed unit is enabled/disabled."""
    if name not in managed():
        return
    import yaml
    p = CONFIG_DIR / "config.yaml"
    if p.is_file():
        try:
            raw = yaml.safe_load(p.read_text()) or {}
            mgr = raw.get("manager") or {}
            en = list(mgr.get("enable") or [])
            if enable and name not in en:
                en.append(name)
            elif not enable and name in en:
                en.remove(name)
            mgr["enable"] = en
            raw["manager"] = mgr
            p.write_text(yaml.dump(raw, sort_keys=False))
        except Exception:
            pass


def _run(cmd: list[str], timeout: int = 10) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, timeout=timeout)


def start(name: str) -> bool:
    r = _run(["systemctl", "start", f"{name}.service"])
    if r.returncode != 0:
        logger.error("systemctl start %s failed: %s", name, r.stderr.strip())
    return r.returncode == 0


def stop(name: str) -> bool:
    r = _run(["systemctl", "stop", f"{name}.service"])
    if r.returncode != 0:
        logger.error("systemctl stop %s failed: %s", name, r.stderr.strip())
    return r.returncode == 0


def restart(name: str) -> bool:
    r = _run(["systemctl", "restart", f"{name}.service"])
    if r.returncode != 0:
        logger.error("systemctl restart %s failed: %s", name, r.stderr.strip())
    return r.returncode == 0


def reload(name: str) -> bool:
    r = _run(["systemctl", "reload", f"{name}.service"])
    if r.returncode != 0:
        logger.error("systemctl reload %s failed: %s", name, r.stderr.strip())
    return r.returncode == 0


def enable(name: str) -> bool:
    r = _run(["systemctl", "enable", f"{name}.service"])
    return r.returncode == 0


def disable(name: str) -> bool:
    r = _run(["systemctl", "disable", f"{name}.service"])
    return r.returncode == 0


def logs(name: str, lines: int = 20) -> list[str]:
    r = _run(["journalctl", "-u", f"{name}.service", "-n", str(lines),
              "--no-pager", "-o", "cat", "--no-hostname"], timeout=5)
    if r.returncode != 0:
        return [f"(no logs: {r.stderr.strip()})"]
    return [l for l in r.stdout.splitlines() if l.strip()][-lines:]
