"""macOS Keychain credential storage using the native `/usr/bin/security` tool."""

from __future__ import annotations

import subprocess
import sys
from typing import Optional

KEYCHAIN_SERVICE = "neu-ipgw"
SECURITY_BIN = "/usr/bin/security"


class KeychainError(RuntimeError):
    """Raised when reading or writing macOS Keychain fails."""


def _ensure_macos() -> None:
    if sys.platform != "darwin":
        raise KeychainError("macOS 钥匙串仅在 Darwin/macOS 环境下可用")


def set_password(username: str, password: str, service: str = KEYCHAIN_SERVICE) -> None:
    """Save or update the campus network password in macOS Keychain."""
    _ensure_macos()
    if not username or not password:
        raise KeychainError("用户名和密码不能为空")

    proc = subprocess.run(
        [
            SECURITY_BIN,
            "add-generic-password",
            "-U",
            "-s",
            service,
            "-a",
            username,
            "-w",
            password,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise KeychainError(f"写入 macOS 钥匙串失败: {detail}")


def get_password(username: str, service: str = KEYCHAIN_SERVICE) -> Optional[str]:
    """Retrieve password for `username` from macOS Keychain, or None if not found."""
    _ensure_macos()
    if not username:
        return None

    proc = subprocess.run(
        [
            SECURITY_BIN,
            "find-generic-password",
            "-s",
            service,
            "-a",
            username,
            "-w",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return proc.stdout.rstrip("\r\n")
    # Exit code 44 means item not found in Keychain
    if proc.returncode == 44:
        return None
    detail = (proc.stderr or proc.stdout).strip()
    raise KeychainError(f"读取 macOS 钥匙串失败: {detail}")


def delete_password(username: str, service: str = KEYCHAIN_SERVICE) -> bool:
    """Remove stored password from macOS Keychain. Returns True if removed."""
    _ensure_macos()
    if not username:
        return False

    proc = subprocess.run(
        [
            SECURITY_BIN,
            "delete-generic-password",
            "-s",
            service,
            "-a",
            username,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return True
    if proc.returncode == 44:
        return False
    detail = (proc.stderr or proc.stdout).strip()
    raise KeychainError(f"删除 macOS 钥匙串凭据失败: {detail}")
