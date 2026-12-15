"""Windows Credential Manager backend. Imported only on Windows."""

import ctypes as ct
from ctypes import wintypes as wt
from typing import Optional

from neu_ipgw.keychain import KeychainError

_GENERIC = 1
_LOCAL_MACHINE = 2  # Persist for this user on this computer only.
_NOT_FOUND = 1168


class _Credential(ct.Structure):
    # CREDENTIALW, wincred.h
    _fields_ = [
        ("Flags", wt.DWORD),
        ("Type", wt.DWORD),
        ("TargetName", wt.LPWSTR),
        ("Comment", wt.LPWSTR),
        ("LastWritten", wt.FILETIME),
        ("CredentialBlobSize", wt.DWORD),
        ("CredentialBlob", ct.c_void_p),
        ("Persist", wt.DWORD),
        ("AttributeCount", wt.DWORD),
        ("Attributes", ct.c_void_p),
        ("TargetAlias", wt.LPWSTR),
        ("UserName", wt.LPWSTR),
    ]


_api = ct.WinDLL("advapi32", use_last_error=True)
_PCred = ct.POINTER(_Credential)
_api.CredWriteW.argtypes = [_PCred, wt.DWORD]
_api.CredWriteW.restype = wt.BOOL
_api.CredReadW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ct.POINTER(_PCred)]
_api.CredReadW.restype = wt.BOOL
_api.CredDeleteW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD]
_api.CredDeleteW.restype = wt.BOOL
_api.CredFree.argtypes = [ct.c_void_p]
_api.CredFree.restype = None


def _error(code: int) -> KeychainError:
    return KeychainError(f"Windows 凭据管理器操作失败 (WinError {code}): {ct.FormatError(code)}")


def write(target: str, username: str, password: str) -> None:
    data = password.encode("utf-16-le")
    blob = ct.create_string_buffer(data)
    cred = _Credential(
        Type=_GENERIC, TargetName=target, UserName=username, Persist=_LOCAL_MACHINE,
        CredentialBlobSize=len(data), CredentialBlob=ct.cast(blob, ct.c_void_p),
    )
    if not _api.CredWriteW(ct.byref(cred), 0):
        raise _error(ct.get_last_error())


def read(target: str) -> Optional[str]:
    ptr = _PCred()
    if not _api.CredReadW(target, _GENERIC, 0, ct.byref(ptr)):
        code = ct.get_last_error()
        if code == _NOT_FOUND:
            return None
        raise _error(code)
    try:
        cred = ptr.contents
        return ct.string_at(cred.CredentialBlob, cred.CredentialBlobSize).decode("utf-16-le")
    except UnicodeDecodeError as exc:
        raise KeychainError("Windows 凭据格式无效，请重新运行 neu-ipgw setup") from exc
    finally:
        _api.CredFree(ptr)


def delete(target: str) -> bool:
    if _api.CredDeleteW(target, _GENERIC, 0):
        return True
    code = ct.get_last_error()
    if code == _NOT_FOUND:
        return False
    raise _error(code)
