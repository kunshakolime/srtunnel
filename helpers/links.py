"""
helpers/links.py

Share-link URI templates and the client context used to fill them.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = Path(os.environ.get("SRTUNNEL_CONFIG_DIR", "/root/.config/srtunnel"))

DEFAULT_TEMPLATES_FILE = BASE_DIR / "configs" / "link_templates.json"
RUNTIME_TEMPLATES_FILE = CONFIG_DIR / "link_templates.json"


def _read_templates_file(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def load_templates(kind: str = "xray") -> list[dict]:
    """Load templates from the runtime override if present, else the repo default."""
    try:
        runtime_present = RUNTIME_TEMPLATES_FILE.is_file()
    except OSError:
        runtime_present = False
    path = RUNTIME_TEMPLATES_FILE if runtime_present else DEFAULT_TEMPLATES_FILE
    try:
        data = _read_templates_file(path)
    except Exception as e:
        if path != DEFAULT_TEMPLATES_FILE:
            logger.warning("Cannot read %s (%s); using default templates", path, e)
            try:
                data = _read_templates_file(DEFAULT_TEMPLATES_FILE)
            except Exception as e2:
                logger.error("Cannot read default link templates: %s", e2)
                return []
        else:
            logger.error("Cannot read default link templates: %s", e)
            return []

    items = data.get(kind) or []
    if not isinstance(items, list):
        return []
    return [
        item for item in items
        if isinstance(item, dict) and item.get("id") and item.get("template")
    ]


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
    return ctx
