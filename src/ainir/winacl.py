"""Windows file ACL checks for private files, with ctypes only (no pywin32).

On POSIX the proxy's private files are checked by owner and mode bits.
Windows has no mode bits that mean anything: who may read or write a file is
decided by its owner and its discretionary ACL (DACL).  This module reads
both through the Win32 security API and reports, in words, every reason a
path is not private to the current user:

* the owner is not the current user, ``SYSTEM`` or ``Administrators``;
* the DACL is missing (a NULL DACL lets everyone do everything);
* an allow entry gives someone else a right that changes the file or its
  permissions (write, append, delete, change the ACL or owner, generic write
  or generic all), or, for a secret such as a signing key or token, a right
  to read it.

Entries that only apply to children (inherit-only) are ignored for the path
itself.  ``make_private`` replaces a path's DACL with a protected one that
gives full control to the current user, ``SYSTEM`` and ``Administrators``
only, which is what the proxy uses when it creates its own files.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys

SYSTEM_SID = "S-1-5-18"
ADMINISTRATORS_SID = "S-1-5-32-544"
OWNER_RIGHTS_SID = "S-1-3-4"
TRUSTED_SIDS = frozenset({SYSTEM_SID, ADMINISTRATORS_SID})

_WRITE_MASK = (
    0x00000002  # FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x00000004  # FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x00000010  # FILE_WRITE_EA
    | 0x00000040  # FILE_DELETE_CHILD
    | 0x00000100  # FILE_WRITE_ATTRIBUTES
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x40000000  # GENERIC_WRITE
    | 0x10000000  # GENERIC_ALL
)
_READ_MASK = (
    0x00000001  # FILE_READ_DATA
    | 0x80000000  # GENERIC_READ
    | 0x10000000  # GENERIC_ALL
)
_ALLOW_TYPES = {0x0, 0x9}  # ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE
_INHERIT_ONLY = 0x08

_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x1
_DACL_SECURITY_INFORMATION = 0x4
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1


class WindowsACLError(OSError):
    pass


def _api():  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetAce.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    advapi32.SetFileSecurityW.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return ctypes, wintypes, advapi32, kernel32


def _sid_string(ctypes, wintypes, advapi32, kernel32, sid) -> str:  # pragma: no cover - Windows only
    text = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        raise WindowsACLError(ctypes.get_last_error(), "ConvertSidToStringSidW failed")
    try:
        return str(text.value)
    finally:
        kernel32.LocalFree(text)


def current_user_sid() -> str:  # pragma: no cover - Windows only
    ctypes, wintypes, advapi32, kernel32 = _api()
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise WindowsACLError(ctypes.get_last_error(), "OpenProcessToken failed")
    try:
        size = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token, _TOKEN_USER, buffer, size, ctypes.byref(size)):
            raise WindowsACLError(ctypes.get_last_error(), "GetTokenInformation failed")
        # TOKEN_USER starts with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }.
        sid = ctypes.c_void_p.from_buffer(buffer).value
        return _sid_string(ctypes, wintypes, advapi32, kernel32, sid)
    finally:
        kernel32.CloseHandle(token)


def read_acl(path: str | os.PathLike[str]) -> tuple[str, list[tuple[int, int, int, str]] | None]:  # pragma: no cover - Windows only
    """``(owner_sid, [(ace_type, ace_flags, mask, sid), ...])``; the list is ``None`` for a NULL DACL."""

    ctypes, wintypes, advapi32, kernel32 = _api()
    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    status = advapi32.GetNamedSecurityInfoW(
        str(path), _SE_FILE_OBJECT, _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
        ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor),
    )
    if status != 0:
        raise WindowsACLError(status, f"cannot read the security of {path} (error {status})")
    try:
        owner_sid = _sid_string(ctypes, wintypes, advapi32, kernel32, owner)
        if not dacl.value:
            return owner_sid, None

        class ACL(ctypes.Structure):
            _fields_ = [("AclRevision", ctypes.c_ubyte), ("Sbz1", ctypes.c_ubyte), ("AclSize", ctypes.c_ushort),
                        ("AceCount", ctypes.c_ushort), ("Sbz2", ctypes.c_ushort)]

        class ACE_HEADER(ctypes.Structure):
            _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", ctypes.c_ushort)]

        acl = ACL.from_address(dacl.value)
        entries: list[tuple[int, int, int, str]] = []
        for index in range(acl.AceCount):
            ace = ctypes.c_void_p()
            if not advapi32.GetAce(dacl, index, ctypes.byref(ace)):
                raise WindowsACLError(ctypes.get_last_error(), "GetAce failed")
            header = ACE_HEADER.from_address(ace.value)
            if header.AceType not in _ALLOW_TYPES and header.AceType not in {0x1, 0xA}:
                # Object and audit entries do not grant file access here.
                continue
            mask = ctypes.c_uint32.from_address(ace.value + ctypes.sizeof(ACE_HEADER)).value
            sid_address = ace.value + ctypes.sizeof(ACE_HEADER) + 4
            sid = _sid_string(ctypes, wintypes, advapi32, kernel32, ctypes.c_void_p(sid_address))
            entries.append((header.AceType, header.AceFlags, mask, sid))
        return owner_sid, entries
    finally:
        kernel32.LocalFree(descriptor)


def acl_problems(
    owner_sid: str,
    entries: list[tuple[int, int, int, str]] | None,
    *,
    user_sid: str,
    secret: bool,
) -> list[str]:
    """Pure check of an owner and DACL (testable on any platform)."""

    trusted = set(TRUSTED_SIDS) | {user_sid}
    problems: list[str] = []
    if owner_sid not in trusted:
        problems.append(f"belongs to another account ({owner_sid})")
    if entries is None:
        problems.append("has no access list, so everyone may change it")
        return problems
    for ace_type, flags, mask, sid in entries:
        if ace_type not in _ALLOW_TYPES or flags & _INHERIT_ONLY:
            continue
        who = sid
        if sid == OWNER_RIGHTS_SID:
            if owner_sid in trusted:
                continue
            who = f"the owner {owner_sid}"
        if who in trusted:
            continue
        if mask & _WRITE_MASK:
            problems.append(f"can be changed by {who} (access mask 0x{mask:08x})")
        elif secret and mask & _READ_MASK:
            problems.append(f"can be read by {who} (access mask 0x{mask:08x})")
    return problems


def path_problems(path: str | os.PathLike[str], *, secret: bool = False) -> list[str]:  # pragma: no cover - Windows only
    owner_sid, entries = read_acl(path)
    return acl_problems(owner_sid, entries, user_sid=current_user_sid(), secret=secret)


def make_private(path: str | os.PathLike[str]) -> None:
    """Give the path a protected DACL: full control for this user, SYSTEM and Administrators only.

    A no-op outside Windows, where the caller's mode bits already did this.
    """

    if os.name != "nt":
        return
    ctypes, wintypes, advapi32, kernel32 = _api()  # pragma: no cover - Windows only
    user = current_user_sid()  # pragma: no cover
    inherit = "OICI" if Path(path).is_dir() else ""  # pragma: no cover
    sddl = f"D:P(A;{inherit};FA;;;{SYSTEM_SID})(A;{inherit};FA;;;{ADMINISTRATORS_SID})(A;{inherit};FA;;;{user})"  # pragma: no cover
    descriptor = ctypes.c_void_p()  # pragma: no cover
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):  # pragma: no cover
        raise WindowsACLError(ctypes.get_last_error(), "cannot build a private access list")
    try:  # pragma: no cover
        if not advapi32.SetFileSecurityW(str(path), _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION, descriptor):
            raise WindowsACLError(ctypes.get_last_error(), f"cannot make {path} private")
    finally:  # pragma: no cover
        kernel32.LocalFree(descriptor)


__all__ = [
    "ADMINISTRATORS_SID",
    "SYSTEM_SID",
    "WindowsACLError",
    "acl_problems",
    "current_user_sid",
    "make_private",
    "path_problems",
    "read_acl",
]

if __name__ == "__main__" and sys.platform == "win32":  # pragma: no cover
    for item in sys.argv[1:]:
        print(item, path_problems(item, secret=True))
