"""Start a process in a Windows AppContainer, with ctypes only.

An AppContainer is the isolation Windows itself uses for store apps and
browser tabs.  A process in one can open only what names its container (or
all containers) in an access list, whatever the person who started it may
open, and has no network unless it was given the capability.  The kernel
enforces both, and neither needs an administrator.

This module knows about containers, access lists and processes; what a box
should see is decided in :mod:`ainir.shell_gate.box`.
"""
from __future__ import annotations

from contextlib import contextmanager
import os
import subprocess
import sys
from typing import Any, Iterator, Mapping, Sequence

# Rights, as the access list of a file names them.
READ = 0x1200A9          # read and execute
MODIFY = 0x1301BF        # read, write, execute, delete
ATTRIBUTES = 0x100080    # see that it exists, nothing more
CHANGE = 0x000D0156      # write, append, attributes, delete, delete child, change the list or the owner
TAKE_AWAY = 0x000D0040   # delete, delete child, change the list or the owner
FULL = 0x1F01FF

ALL_CONTAINERS = "S-1-15-2-1"
ALL_RESTRICTED_CONTAINERS = "S-1-15-2-2"
INTERNET_CLIENT = "S-1-15-3-1"
PRIVATE_NETWORK = "S-1-15-3-3"

_GRANT, _DENY, _REVOKE = 1, 3, 4
_INHERIT = 0x3  # files and folders below
_DACL = 0x4


class AppContainerError(OSError):
    """Windows refused a step; nothing was started."""


def _load() -> Any:  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes as w

    class Api:
        pass

    api = Api()
    api.ctypes, api.w = ctypes, w
    api.k = k = ctypes.WinDLL("kernel32", use_last_error=True)
    api.a = a = ctypes.WinDLL("advapi32", use_last_error=True)
    api.u = u = ctypes.WinDLL("userenv", use_last_error=True)
    api.o = ctypes.WinDLL("ole32")
    P, D, H, S = ctypes.c_void_p, w.DWORD, w.HANDLE, w.LPCWSTR

    class Trustee(ctypes.Structure):
        _fields_ = [("pMultipleTrustee", P), ("MultipleTrusteeOperation", ctypes.c_int), ("TrusteeForm", ctypes.c_int), ("TrusteeType", ctypes.c_int), ("ptstrName", P)]

    class Explicit(ctypes.Structure):
        _fields_ = [("grfAccessPermissions", D), ("grfAccessMode", ctypes.c_int), ("grfInheritance", D), ("Trustee", Trustee)]

    class SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", P), ("Attributes", D)]

    class SecurityCapabilities(ctypes.Structure):
        _fields_ = [("AppContainerSid", P), ("Capabilities", ctypes.POINTER(SidAndAttributes)), ("CapabilityCount", D), ("Reserved", D)]

    class StartupInfo(ctypes.Structure):
        _fields_ = [
            ("cb", D), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR), ("lpTitle", w.LPWSTR), ("dwX", D), ("dwY", D), ("dwXSize", D), ("dwYSize", D),
            ("dwXCountChars", D), ("dwYCountChars", D), ("dwFillAttribute", D), ("dwFlags", D), ("wShowWindow", w.WORD), ("cbReserved2", w.WORD),
            ("lpReserved2", P), ("hStdInput", H), ("hStdOutput", H), ("hStdError", H), ("lpAttributeList", P),
        ]

    class ProcessInformation(ctypes.Structure):
        _fields_ = [("hProcess", H), ("hThread", H), ("dwProcessId", D), ("dwThreadId", D)]

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", D), ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", D), ("Affinity", ctypes.c_size_t), ("PriorityClass", D), ("SchedulingClass", D),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [("Basic", BasicLimits), ("Io", ctypes.c_uint64 * 6), ("Memory", ctypes.c_size_t * 4)]

    api.Trustee, api.Explicit, api.SidAndAttributes, api.SecurityCapabilities = Trustee, Explicit, SidAndAttributes, SecurityCapabilities
    api.StartupInfo, api.ProcessInformation, api.ExtendedLimits = StartupInfo, ProcessInformation, ExtendedLimits

    def declare(function: Any, result: Any, *arguments: Any) -> None:
        function.restype, function.argtypes = result, list(arguments)

    PP = ctypes.POINTER(P)
    declare(u.CreateAppContainerProfile, ctypes.c_long, S, S, S, P, D, PP)
    declare(u.DeriveAppContainerSidFromAppContainerName, ctypes.c_long, S, PP)
    declare(u.DeleteAppContainerProfile, ctypes.c_long, S)
    declare(u.GetAppContainerFolderPath, ctypes.c_long, S, ctypes.POINTER(w.LPWSTR))
    declare(api.o.CoTaskMemFree, None, P)
    declare(a.ConvertSidToStringSidW, w.BOOL, P, ctypes.POINTER(w.LPWSTR))
    declare(a.ConvertStringSidToSidW, w.BOOL, S, PP)
    declare(a.GetNamedSecurityInfoW, D, S, ctypes.c_int, D, PP, PP, PP, PP, PP)
    declare(a.SetNamedSecurityInfoW, D, S, ctypes.c_int, D, P, P, P, P)
    declare(a.SetEntriesInAclW, D, D, ctypes.POINTER(Explicit), P, PP)
    declare(k.LocalFree, P, P)
    declare(k.InitializeProcThreadAttributeList, w.BOOL, P, D, D, ctypes.POINTER(ctypes.c_size_t))
    declare(k.UpdateProcThreadAttribute, w.BOOL, P, D, ctypes.c_size_t, P, ctypes.c_size_t, P, P)
    declare(k.DeleteProcThreadAttributeList, None, P)
    declare(k.CreateProcessW, w.BOOL, S, w.LPWSTR, P, P, w.BOOL, D, P, S, P, P)
    declare(k.CreateJobObjectW, H, P, S)
    declare(k.SetInformationJobObject, w.BOOL, H, ctypes.c_int, P, D)
    declare(k.TerminateJobObject, w.BOOL, H, w.UINT)
    declare(k.WaitForSingleObject, D, H, D)
    declare(k.GetExitCodeProcess, w.BOOL, H, ctypes.POINTER(D))
    declare(k.CloseHandle, w.BOOL, H)
    declare(k.SetHandleInformation, w.BOOL, H, D, D)
    return api


_API: Any = None


def _api() -> Any:  # pragma: no cover - Windows only
    global _API
    if _API is None:
        if sys.platform != "win32":
            raise AppContainerError("AppContainers exist only on Windows")
        _API = _load()
    return _API


def _check(ok: Any, what: str) -> None:  # pragma: no cover - Windows only
    if not ok:
        code = _api().ctypes.get_last_error()
        raise AppContainerError(code, f"{what} failed (error {code})")


@contextmanager
def _sid(text: str) -> Iterator[Any]:  # pragma: no cover - Windows only
    api = _api()
    value = api.ctypes.c_void_p()
    _check(api.a.ConvertStringSidToSidW(text, api.ctypes.byref(value)), "ConvertStringSidToSid")
    try:
        yield value
    finally:
        api.k.LocalFree(value)


def profile(name: str) -> tuple[str, str]:  # pragma: no cover - Windows only
    """``(sid, folder)`` of the container ``name``, created if it is new."""

    api, c = _api(), _api().ctypes
    value = c.c_void_p()
    status = api.u.CreateAppContainerProfile(name, "AiNIR box", "Commands AiNIR could not prove", None, 0, c.byref(value)) & 0xFFFFFFFF
    if status == 0x800700B7:  # it exists
        status = api.u.DeriveAppContainerSidFromAppContainerName(name, c.byref(value)) & 0xFFFFFFFF
    if status:
        raise AppContainerError(status, f"CreateAppContainerProfile failed (0x{status:08x})")
    try:
        text = api.w.LPWSTR()
        _check(api.a.ConvertSidToStringSidW(value, c.byref(text)), "ConvertSidToStringSid")
        sid = str(text.value)
        api.k.LocalFree(c.cast(text, c.c_void_p))
    finally:
        api.k.LocalFree(value)
    folder = api.w.LPWSTR()
    status = api.u.GetAppContainerFolderPath(sid, c.byref(folder)) & 0xFFFFFFFF
    if status:
        raise AppContainerError(status, f"GetAppContainerFolderPath failed (0x{status:08x})")
    path = str(folder.value)
    api.o.CoTaskMemFree(c.cast(folder, c.c_void_p))
    return sid, path


def delete_profile(name: str) -> None:  # pragma: no cover - Windows only
    _api().u.DeleteAppContainerProfile(name)


def set_access(path: str, sid: str, *, allow: int = 0, deny: int = 0, inherit: bool = True) -> None:  # pragma: no cover - Windows only
    """Make ``path``'s own entries for ``sid`` exactly these.  Entries for
    anyone else stay as they are."""

    from ..winacl import read_acl

    _, entries = read_acl(path)
    flags = _INHERIT if inherit and os.path.isdir(path) else 0
    wanted = {*([(0, flags, allow)] if allow else []), *([(1, flags, deny)] if deny else [])}
    have = {(kind, item_flags & 0x0F, mask) for kind, item_flags, mask, who in entries or [] if who == sid and not item_flags & 0x10}
    if have == wanted:
        return  # setting it again would walk the whole tree
    api, c = _api(), _api().ctypes
    old, descriptor = c.c_void_p(), c.c_void_p()
    status = api.a.GetNamedSecurityInfoW(path, 1, _DACL, None, None, c.byref(old), None, c.byref(descriptor))
    if status:
        raise AppContainerError(status, f"cannot read the access list of {path} (error {status})")
    made: list[Any] = []
    try:
        with _sid(sid) as who:
            current = old
            for mode, mask in ((_REVOKE, 0), (_GRANT, allow), (_DENY, deny)):
                if mode != _REVOKE and not mask:
                    continue
                entry = api.Explicit(mask, mode, flags, api.Trustee(None, 0, 0, 0, who.value))
                new = c.c_void_p()
                status = api.a.SetEntriesInAclW(1, c.byref(entry), current, c.byref(new))
                if status:
                    raise AppContainerError(status, f"cannot change the access list of {path} (error {status})")
                made.append(new)
                current = new
            status = api.a.SetNamedSecurityInfoW(path, 1, _DACL, None, None, current, None)
            if status:
                raise AppContainerError(status, f"cannot change who may open {path} (error {status})")
    finally:
        for item in made:
            api.k.LocalFree(item)
        api.k.LocalFree(descriptor)


class Process:  # pragma: no cover - Windows only
    """A started command.  Everything it starts ends with it."""

    def __init__(self, handle: Any, job: Any) -> None:
        self._handle, self._job = handle, job

    def wait(self, timeout: float | None = None) -> int:
        api = _api()
        done = api.k.WaitForSingleObject(self._handle, 0xFFFFFFFF if timeout is None else int(timeout * 1000))
        if done == 0x102:
            raise subprocess.TimeoutExpired("the box", timeout or 0)
        code = api.w.DWORD()
        _check(api.k.GetExitCodeProcess(self._handle, api.ctypes.byref(code)), "GetExitCodeProcess")
        return int(code.value)

    def kill(self) -> None:
        _api().k.TerminateJobObject(self._job, 1)

    def close(self) -> None:
        api = _api()
        for item in (self._job, self._handle):  # closing the job ends what is left in it
            api.k.CloseHandle(item)


def start(
    argv: Sequence[str],
    *,
    sid: str,
    cwd: str,
    environment: Mapping[str, str],
    capabilities: Sequence[str] = (),
    restricted: bool = False,
    stdin: int,
    stdout: int,
    stderr: int,
) -> Process:  # pragma: no cover - Windows only
    """Start ``argv`` in the container.  The three streams are file
    descriptors and must not be a console: a process that shares the person's
    console could type into it."""

    import msvcrt

    api, c = _api(), _api().ctypes
    keep: list[Any] = []
    held: list[Any] = []
    try:
        capability = (api.SidAndAttributes * max(1, len(capabilities)))()
        container = c.c_void_p()
        _check(api.a.ConvertStringSidToSidW(sid, c.byref(container)), "ConvertStringSidToSid")
        held.append(container)
        for number, text in enumerate(capabilities):
            value = c.c_void_p()
            _check(api.a.ConvertStringSidToSidW(text, c.byref(value)), "ConvertStringSidToSid")
            held.append(value)
            capability[number] = api.SidAndAttributes(value.value, 4)
        security = api.SecurityCapabilities(container.value, capability, len(capabilities), 0)

        job = api.k.CreateJobObjectW(None, None)
        _check(job, "CreateJobObject")
        limits = api.ExtendedLimits()
        limits.Basic.LimitFlags = 0x2000  # end everything when the job is closed
        _check(api.k.SetInformationJobObject(job, 9, c.byref(limits), c.sizeof(limits)), "SetInformationJobObject")
        # No clipboard, no other program's windows, no log-off, no settings.
        interface = api.w.DWORD(0xFF)
        _check(api.k.SetInformationJobObject(job, 4, c.byref(interface), c.sizeof(interface)), "SetInformationJobObject")

        streams = [msvcrt.get_osfhandle(item) for item in (stdin, stdout, stderr)]
        for item in streams:
            _check(api.k.SetHandleInformation(item, 1, 1), "SetHandleInformation")
        unique = list(dict.fromkeys(streams))
        handles = (api.w.HANDLE * len(unique))(*unique)
        jobs = (api.w.HANDLE * 1)(job)
        opt_out = api.w.DWORD(1)
        attributes = [(0x20009, security), (0x20002, handles), (0x2000D, jobs), *([(0x2000F, opt_out)] if restricted else [])]
        size = c.c_size_t()
        api.k.InitializeProcThreadAttributeList(None, len(attributes), 0, c.byref(size))
        table = c.create_string_buffer(size.value)
        _check(api.k.InitializeProcThreadAttributeList(table, len(attributes), 0, c.byref(size)), "InitializeProcThreadAttributeList")
        for number, value in attributes:
            _check(api.k.UpdateProcThreadAttribute(table, 0, number, c.byref(value), c.sizeof(value), None, None), "UpdateProcThreadAttribute")
        keep += [security, handles, jobs, opt_out, table]

        info = api.StartupInfo()
        info.cb = c.sizeof(info)
        info.dwFlags = 0x100
        info.hStdInput, info.hStdOutput, info.hStdError = streams
        info.lpAttributeList = c.cast(table, c.c_void_p)
        block = c.create_unicode_buffer("".join(f"{key}={value}\0" for key, value in sorted(environment.items(), key=lambda item: item[0].upper())) + "\0")
        line = c.create_unicode_buffer(subprocess.list2cmdline(argv))
        started = api.ProcessInformation()
        # extended startup info, Unicode environment, a console of its own that nobody sees
        flags = 0x00080000 | 0x00000400 | 0x08000000
        ok = api.k.CreateProcessW(argv[0], line, None, None, True, flags, c.byref(block), cwd, c.byref(info), c.byref(started))
        code = c.get_last_error()
        api.k.DeleteProcThreadAttributeList(table)
        if not ok:
            api.k.CloseHandle(job)
            raise AppContainerError(code, f"Windows did not start {argv[0]} in the box (error {code})")
        api.k.CloseHandle(started.hThread)
        return Process(started.hProcess, job)
    finally:
        for item in held:
            api.k.LocalFree(item)


__all__ = [
    "ALL_CONTAINERS", "ALL_RESTRICTED_CONTAINERS", "ATTRIBUTES", "AppContainerError", "CHANGE", "FULL", "INTERNET_CLIENT", "MODIFY", "PRIVATE_NETWORK",
    "Process", "READ", "TAKE_AWAY", "delete_profile", "profile", "set_access", "start",
]
