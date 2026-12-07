"""Non-sensitive local configuration management for neu-ipgw.

Passwords are NEVER stored here; they live exclusively in macOS Keychain.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Optional

DEFAULT_CONFIG_DIR = Path.home() / ".config" / "neu-ipgw"
DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_DIR / "config.json"


@dataclass
class AppConfig:
    username: str = ""
    ac_id: int = 15
    interface: Optional[str] = None
    cached_ips: Dict[str, str] = field(default_factory=dict)


def load_config(path: Path = DEFAULT_CONFIG_PATH) -> AppConfig:
    if not path.exists():
        return AppConfig()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return AppConfig()

    return AppConfig(
        username=str(raw.get("username", "")),
        ac_id=int(raw.get("ac_id", 15)),
        interface=raw.get("interface") or None,
        cached_ips=dict(raw.get("cached_ips") or {}),
    )


def save_config(cfg: AppConfig, path: Path = DEFAULT_CONFIG_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(asdict(cfg), ensure_ascii=False, indent=2) + "\n"
    path.write_text(payload, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
