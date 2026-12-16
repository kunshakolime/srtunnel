"""
helpers/tuning.py

Kernel tuning (sysctl buffers and nftables port routing) used by the CLI.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional, Union

from helpers import config

_logger = logging.getLogger("srtunnel.tuning")


class TuningError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _fmt_bytes(n: int) -> str:
    if n >= 1024 * 1024 * 1024 and n % (1024 * 1024 * 1024) == 0:
        return f"{n // (1024 * 1024 * 1024)} GB"
    if n >= 1024 * 1024 and n % (1024 * 1024) == 0:
        return f"{n // (1024 * 1024)} MB"
    if n >= 1024 and n % 1024 == 0:
        return f"{n // 1024} KB"
    if n >= 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024 * 1024):.1f} GB"
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def _parse_bytes(val: Union[str, int]) -> int:
    if isinstance(val, int):
        return val
    s = str(val).strip().upper()
    if not s:
        return 16777216
    units = {
        "GB": 1024 * 1024 * 1024,
        "GIB": 1024 * 1024 * 1024,
        "G": 1024 * 1024 * 1024,
        "MB": 1024 * 1024,
        "MIB": 1024 * 1024,
        "M": 1024 * 1024,
        "KB": 1024,
        "KIB": 1024,
        "K": 1024,
        "B": 1,
    }
    for unit, mult in sorted(units.items(), key=lambda x: -len(x[0])):
        if s.endswith(unit):
            num = float(s[:-len(unit)].strip())
            return int(num * mult)
    return int(float(s))


def _read_proc_sysctl(name: str) -> Optional[int]:
    p = Path("/proc/sys/net/core") / name
    if p.is_file():
        try:
            return int(p.read_text().strip())
        except Exception:
            pass
    return None


def get_kernel_tuning() -> dict:
    from helpers import reconcile

    cfg_data = reconcile._load_cfg()
    s_cfg = cfg_data.get("sysctl") or {}
    r_cfg = cfg_data.get("routing") or {}

    live_rmem = _read_proc_sysctl("rmem_max") or s_cfg.get("rmem_max", 16777216)
    live_wmem = _read_proc_sysctl("wmem_max") or s_cfg.get("wmem_max", 16777216)

    cfg_rmem = s_cfg.get("rmem_max", live_rmem)
    cfg_wmem = s_cfg.get("wmem_max", live_wmem)

    rules = []
    for r in r_cfg.get("rules") or []:
        rules.append({
            "proto": r.get("proto", "udp"),
            "dport": str(r.get("dport", "")),
            "redirect": str(r.get("redirect", "")),
            "interface": r.get("interface", "auto"),
        })

    detected_iface = reconcile._detect_interface(cfg_data)
    available_ifaces = reconcile._list_system_interfaces()

    return {
        "sysctl": {
            "rmem_max": cfg_rmem,
            "wmem_max": cfg_wmem,
            "rmem_max_human": _fmt_bytes(cfg_rmem),
            "wmem_max_human": _fmt_bytes(cfg_wmem),
            "live_rmem_max": live_rmem,
            "live_wmem_max": live_wmem,
            "live_rmem_max_human": _fmt_bytes(live_rmem),
            "live_wmem_max_human": _fmt_bytes(live_wmem),
        },
        "routing": {
            "enabled": r_cfg.get("enabled", True),
            "interface": r_cfg.get("interface", "auto"),
            "detected_interface": detected_iface,
            "available_interfaces": available_ifaces,
            "rules": rules,
        }
    }


def update_kernel_tuning(data: dict) -> dict:
    import yaml

    from helpers import reconcile

    cfg_path = config.find_config_path()
    if cfg_path is None:
        raise TuningError("config.yaml not found", 404)

    raw = yaml.safe_load(cfg_path.read_text()) or {}

    sysctl = data.get("sysctl") or {}
    if data.get("sysctl"):
        s_cfg = raw.get("sysctl") or {}
        if sysctl.get("rmem_max") is not None:
            s_cfg["rmem_max"] = _parse_bytes(sysctl["rmem_max"])
        if sysctl.get("wmem_max") is not None:
            s_cfg["wmem_max"] = _parse_bytes(sysctl["wmem_max"])
        raw["sysctl"] = s_cfg

    routing = data.get("routing") or {}
    if data.get("routing"):
        r_cfg = raw.get("routing") or {}
        if routing.get("enabled") is not None:
            r_cfg["enabled"] = bool(routing["enabled"])
        if routing.get("interface") is not None:
            r_cfg["interface"] = routing["interface"]
        if routing.get("rules") is not None:
            r_cfg["rules"] = [
                {
                    "proto": r.get("proto", "udp"),
                    "dport": r.get("dport"),
                    "redirect": r.get("redirect"),
                    "interface": r.get("interface", "auto"),
                }
                for r in routing["rules"]
            ]
        raw["routing"] = r_cfg

        mgr = raw.get("manager") or {}
        enable_list = list(mgr.get("enable") or [])
        if r_cfg.get("enabled", True):
            if "srtunnel-routing" not in enable_list:
                enable_list.append("srtunnel-routing")
        else:
            if "srtunnel-routing" in enable_list:
                enable_list.remove("srtunnel-routing")
        mgr["enable"] = enable_list
        raw["manager"] = mgr

    cfg_path.write_text(yaml.dump(raw, sort_keys=False))

    res = reconcile.run(only="sysctl,routing-nft", force=True)
    _logger.info("Kernel tuning updated (reconcile error: %s)", res.get("error"))

    if res.get("error"):
        raise TuningError(f"Reconcile failed: {res['error']}", 500)

    return get_kernel_tuning()
