"""
helpers/config.py

Neutral config loading used by the CLI.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

CONFIG_DIR = Path(os.environ.get("SRTUNNEL_CONFIG_DIR", "/root/.config/srtunnel"))
CONFIG_FILE = CONFIG_DIR / "config.yaml"


def find_config_path() -> Path | None:
    return CONFIG_FILE if CONFIG_FILE.is_file() else None


def config_write_path() -> Path:
    """Path to write when updating config.yaml."""
    return CONFIG_FILE


def load_raw_config() -> dict:
    import yaml

    path = find_config_path()
    if path is None:
        raise RuntimeError(f"Missing config file: {CONFIG_FILE}")
    return yaml.safe_load(path.read_text()) or {}


def save_raw_config(raw: dict) -> Path:
    import yaml

    path = config_write_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.dump(raw, sort_keys=False))
    return path


def load_config() -> dict:
    raw = load_raw_config()
    app = raw.get("telegram_bot", {}) or {}
    return {
        "CONFIG_FILE":      app.get("config_file", str(CONFIG_DIR / "zivpn.json")),
        "DEFAULT_PASSWORD": app.get("default_password", "123"),
        "DOMAIN":           app.get("domain", ""),
        "DNSTT":            app.get("dnstt", ""),
        "KEY":              app.get("slowdnskey", ""),
        "IFACE":            app.get("interface", "eth0"),
    }


cfg = load_config()
