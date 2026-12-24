"""The inner half of the Windows box.  Runs as the box account.

:mod:`ainir.shell_gate.windows_box` copies this file next to the run's
description and starts it with a plain Python under the box account.  It
gives up what that account may still do, starts the command and waits:

* the command's token may use only what is granted to the account *and* to
  one of the run's own identities (a restricted token), so another
  workspace's box is as closed as the home folder;
* its integrity level is below that of ordinary programs, so nothing on the
  machine is writable unless the gate labelled it for the box.  Windows keeps
  a few folders open to even less (``LocalLow``); setup closes them on the
  drives, and this file in the account's own profile;
* what it creates in memory (processes, pipes) is open to its own run only, so
  two boxes cannot take over each other's processes;
* it gets a window station of its own, which has its own clipboard, and no way
  to the person's.

This file imports nothing from AiNIR, because the box account may not read
AiNIR's folder.
"""
from __future__ import annotations

import ctypes as c
import json
import os
import re
import subprocess
import sys
from typing import Any, Iterator

INTEGRITY_LEVEL = 7936  # between Low (4096) and Medium (8192)
EVERYONE, USERS, RESTRICTED = "S-1-1-0", "S-1-5-32-545", "S-1-5-12"
_FAILED = 125

_P, _D, _H, _S = c.c_void_p, c.c_uint32, c.c_void_p, c.c_wchar_p


class StartupInfo(c.Structure):
    _fields_ = [
        ("cb", _D), ("reserved", _S), ("desktop", _S), ("title", _S), ("numbers", _D * 7), ("flags", _D), ("show", c.c_uint16), ("cb2", c.c_uint16),
        ("reserved2", _P), ("stdin", _H), ("stdout", _H), ("stderr", _H),
    ]


class ProcessInformation(c.Structure):
    _fields_ = [("process", _H), ("thread", _H), ("pid", _D), ("tid", _D)]


class SidAndAttributes(c.Structure):
    _fields_ = [("sid", _P), ("attributes", _D)]


class SecurityAttributes(c.Structure):
    _fields_ = [("size", _D), ("descriptor", _P), ("inherit", c.c_int)]


def declare(function: Any, result: Any, *arguments: Any) -> None:
    function.restype, function.argtypes = result, list(arguments)


def check(value: Any, what: str) -> Any:  # pragma: no cover - Windows only
    if not value:
        code = c.get_last_error()
        raise OSError(code, f"{what} failed (error {code})")
    return value


def environment_block(environment: dict[str, str]) -> Any:
    text = "".join(f"{key}={value}\0" for key, value in sorted(environment.items(), key=lambda item: item[0].upper()))
    return c.create_unicode_buffer(text + "\0")


class Api:  # pragma: no cover - Windows only
    def __init__(self) -> None:
        self.k = k = c.WinDLL("kernel32", use_last_error=True)
        self.a = a = c.WinDLL("advapi32", use_last_error=True)
        PP, PD = c.POINTER(_P), c.POINTER(_D)
        declare(a.ConvertStringSidToSidW, c.c_int, _S, PP)
        declare(a.ConvertSidToStringSidW, c.c_int, _P, PP)
        declare(a.OpenProcessToken, c.c_int, _H, _D, PP)
        declare(a.GetTokenInformation, c.c_int, _H, c.c_int, _P, _D, PD)
        declare(a.SetTokenInformation, c.c_int, _H, c.c_int, _P, _D)
        declare(a.CreateRestrictedToken, c.c_int, _H, _D, _D, _P, _D, _P, _D, _P, PP)
        declare(a.CreateProcessAsUserW, c.c_int, _H, _S, _P, _P, _P, c.c_int, _D, _P, _S, _P, _P)
        declare(a.ConvertStringSecurityDescriptorToSecurityDescriptorW, c.c_int, _S, _D, PP, PD)
        declare(a.GetSecurityDescriptorDacl, c.c_int, _P, c.POINTER(c.c_int), PP, c.POINTER(c.c_int))
        declare(a.GetSecurityDescriptorSacl, c.c_int, _P, c.POINTER(c.c_int), PP, c.POINTER(c.c_int))
        declare(a.ConvertSecurityDescriptorToStringSecurityDescriptorW, c.c_int, _P, _D, _D, PP, PD)
        declare(a.GetKernelObjectSecurity, c.c_int, _H, _D, _P, _D, PD)
        declare(k.CreateFileW, _H, _S, _D, _D, _P, _D, _D, _H)
        declare(a.SetNamedSecurityInfoW, _D, _S, c.c_int, _D, _P, _P, _P, _P)
        declare(k.GetCurrentProcess, _H)
        declare(k.LocalFree, _P, _P)
        declare(k.WaitForSingleObject, _D, _H, _D)
        declare(k.GetExitCodeProcess, c.c_int, _H, PD)
        declare(k.SetHandleInformation, c.c_int, _H, _D, _D)
        declare(k.GetStdHandle, _H, _D)
        declare(k.SetErrorMode, _D, _D)
        declare(k.CloseHandle, c.c_int, _H)
        declare(k.TerminateProcess, c.c_int, _H, _D)

    def sid(self, text: str) -> int:
        """Pointer to a SID that lives as long as the process."""

        value = _P()
        check(self.a.ConvertStringSidToSidW(text, c.byref(value)), f"reading the SID {text}")
        return int(value.value or 0)

    def sid_text(self, pointer: int) -> str:
        text = _P()
        check(self.a.ConvertSidToStringSidW(pointer, c.byref(text)), "ConvertSidToStringSid")
        try:
            return c.wstring_at(text)
        finally:
            self.k.LocalFree(text)

    def token_sid(self, token: Any, kind: int, offset: int) -> str:
        size = _D()
        self.a.GetTokenInformation(token, kind, None, 0, c.byref(size))
        buffer = c.create_string_buffer(size.value)
        check(self.a.GetTokenInformation(token, kind, buffer, size, c.byref(size)), "GetTokenInformation")
        return self.sid_text(_P.from_buffer(buffer, offset).value or 0)

    def own_token(self, access: int) -> Any:
        token = _H()
        check(self.a.OpenProcessToken(self.k.GetCurrentProcess(), access, c.byref(token)), "OpenProcessToken")
        return token

    def descriptor(self, sddl: str) -> tuple[Any, int]:
        value, size = _P(), _D()
        check(self.a.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, c.byref(value), c.byref(size)), "reading a security descriptor")
        return value, size.value


    def open_guarded(self, path: str, access: int) -> int:
        """A handle to the access list and label of a file, folder or link:
        the thing itself, not what a link leads to."""

        name = path if path.startswith("\\\\") else "\\\\?\\" + path  # also for paths over 260 characters
        handle = self.k.CreateFileW(name, access, 7, None, 3, 0x02200000, None)
        if handle in (None, _P(-1).value):
            code = c.get_last_error()
            raise OSError(code, f"cannot read or change who may open {path} (error {code})")
        return int(handle)

    def guard_of(self, handle: int) -> tuple[str, str]:
        """The access list and integrity label as text, as they are stored.
        GetNamedSecurityInfo guesses which entries of older files are
        inherited, and does not always guess right."""

        size = _D()
        self.a.GetKernelObjectSecurity(handle, 0x14, None, 0, c.byref(size))
        found = c.create_string_buffer(size.value)
        check(self.a.GetKernelObjectSecurity(handle, 0x14, found, size, c.byref(size)), "reading an access list")
        return self.descriptor_text(found, 4), self.descriptor_text(found, 0x10)

    def descriptor_text(self, descriptor: Any, what: int) -> str:
        text = _P()
        check(self.a.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, what, c.byref(text), None), "reading an access list")
        try:
            return c.wstring_at(text)
        finally:
            self.k.LocalFree(text)

    def security_text(self, path: str, what: int) -> str:
        """The access list (4) or integrity label (0x10) of a file as text."""

        handle = self.open_guarded(path, 0x20000)
        try:
            return self.guard_of(handle)[0 if what == 4 else 1]
        finally:
            self.k.CloseHandle(handle)

    def low_folders(self, top: str) -> Iterator[str]:
        """Folders under ``top`` that Windows lets programs below the box
        write to.  Links are not followed."""

        waiting = [top]
        while waiting:
            folder = waiting.pop()
            try:
                if is_low(self.security_text(folder, 0x10)):
                    yield folder
                with os.scandir(folder) as found:
                    for item in found:
                        if item.is_dir(follow_symlinks=False) and not item.stat(follow_symlinks=False).st_file_attributes & 0x400:  # type: ignore[attr-defined]
                            waiting.append(item.path)
            except OSError:
                continue  # closed to an administrator, or gone


def is_low(label: str) -> bool:
    """Whether a label (``S:(ML;OICI;NW;;;LW)``) lets the box write, other
    than the gate's own."""

    for name in re.findall(r"\(ML;[^;]*;[^;]*;;;([^)]+)\)", label):
        level = 4096 if name == "LW" else int(name.rpartition("-")[2]) if name.startswith("S-1-16-") else INTEGRITY_LEVEL + 1
        if level < INTEGRITY_LEVEL:
            return True
    return False


def private_to(group: str, own: str) -> str:
    """Who may touch what a box keeps in memory: a token needs the group on
    its ordinary side and this run's own identity on its restricted side, and
    only this run has both.  OW: the account owns every box's processes, and
    an owner could otherwise give itself any right to them."""

    return f"D:(A;;GA;;;SY)(A;;GA;;;{group})(A;;GA;;;{own})(A;;RC;;;OW)"


def _box_token(api: Api, identities: list[str], private: str) -> Any:  # pragma: no cover - Windows only
    token = api.own_token(0xF01FF)
    account = api.token_sid(token, 1, 0)
    # Windows' own files are open to Everyone or Users, reading the registry
    # to RESTRICTED, and the pipes Git Bash makes for itself to the account.
    # No workspace names the account.  The logon is left out on purpose:
    # Windows gives a process started this way the logon identity of the
    # person's own session, which opens their desktop and clipboard.
    names = [EVERYONE, USERS, RESTRICTED, account, *identities]
    limits = (SidAndAttributes * len(names))(*[SidAndAttributes(api.sid(name), 0) for name in names])
    box = _H()
    # 1: drop every privilege except being allowed to walk through folders.
    check(api.a.CreateRestrictedToken(token, 1, 0, None, 0, None, len(names), limits, c.byref(box)), "CreateRestrictedToken")
    level = SidAndAttributes(api.sid(f"S-1-16-{INTEGRITY_LEVEL}"), 0x20)
    check(api.a.SetTokenInformation(box, 25, c.byref(level), c.sizeof(level)), "lowering the integrity level")
    descriptor, _ = api.descriptor(private)
    present, defaulted, entries = c.c_int(), c.c_int(), _P()
    check(api.a.GetSecurityDescriptorDacl(descriptor, c.byref(present), c.byref(entries), c.byref(defaulted)), "GetSecurityDescriptorDacl")
    default = _P(entries.value)
    check(api.a.SetTokenInformation(box, 6, c.byref(default), c.sizeof(default)), "setting the default access list")
    return box


def _close_profile(api: Api) -> None:  # pragma: no cover - Windows only
    """Nothing a run writes may wait for the next one in the account's own
    profile, so its ``LocalLow`` gets the ordinary label."""

    descriptor, _ = api.descriptor("S:(ML;OICI;NW;;;ME)")
    present, defaulted, label = c.c_int(), c.c_int(), _P()
    check(api.a.GetSecurityDescriptorSacl(descriptor, c.byref(present), c.byref(label), c.byref(defaulted)), "GetSecurityDescriptorSacl")
    # Its real profile, not the empty one in the command's variables.
    profile = c.WinDLL("userenv", use_last_error=True).GetUserProfileDirectoryW
    declare(profile, c.c_int, _H, _P, _P)
    home, size = c.create_unicode_buffer(1024), _D(1024)
    check(profile(api.own_token(8), home, c.byref(size)), "finding the account's profile")
    for folder in list(api.low_folders(home.value)):
        status = api.a.SetNamedSecurityInfoW(folder, 1, 0x10, None, None, None, label)
        if status:
            raise OSError(status, f"cannot close {folder} (error {status})")


def _own_desktop(api: Api, private: str) -> str:  # pragma: no cover - Windows only
    u = c.WinDLL("user32", use_last_error=True)
    declare(u.CreateWindowStationW, _H, _S, _D, _D, _P)
    declare(u.SetProcessWindowStation, c.c_int, _H)
    declare(u.CreateDesktopW, _H, _S, _P, _P, _D, _D, _P)
    declare(u.GetUserObjectInformationW, c.c_int, _H, c.c_int, _P, _D, _P)
    descriptor, _ = api.descriptor(f"{private}S:(ML;;NW;;;S-1-16-{INTEGRITY_LEVEL})")
    attributes = SecurityAttributes(c.sizeof(SecurityAttributes), descriptor, 0)
    station = check(u.CreateWindowStationW(None, 0, 0x02000000, c.byref(attributes)), "CreateWindowStation")
    name = c.create_unicode_buffer(256)
    check(u.GetUserObjectInformationW(station, 2, name, c.sizeof(name), None), "naming the window station")
    check(u.SetProcessWindowStation(station), "SetProcessWindowStation")
    check(u.CreateDesktopW("box", None, None, 0, 0x10000000, c.byref(attributes)), "CreateDesktop")
    return f"{name.value}\\box"


def _own_names(api: Api, names: list[str], private: str) -> list[Any]:  # pragma: no cover - Windows only
    """Make the places where Git Bash's programs share memory, open to this
    run only.  The command itself may not make names in the person's session."""

    class Text(c.Structure):
        _fields_ = [("length", c.c_uint16), ("maximum", c.c_uint16), ("text", _S)]

    class Attributes(c.Structure):
        _fields_ = [("size", _D), ("root", _P), ("name", _P), ("flags", _D), ("descriptor", _P), ("quality", _P)]

    n = c.WinDLL("ntdll")
    declare(n.NtCreateDirectoryObject, _D, _P, _D, _P)
    session = _D()
    declare(api.k.ProcessIdToSessionId, c.c_int, _D, _P)
    check(api.k.ProcessIdToSessionId(os.getpid(), c.byref(session)), "ProcessIdToSessionId")
    descriptor, _ = api.descriptor(f"{private}S:(ML;;NW;;;S-1-16-{INTEGRITY_LEVEL})")
    made = []
    for place in ("\\BaseNamedObjects", *([f"\\Sessions\\BNOLINKS\\{session.value}"] if session.value else [])):
        for name in names:
            path = f"{place}\\{name}"
            text = Text(len(path) * 2, len(path) * 2 + 2, path)
            attributes = Attributes(c.sizeof(Attributes), None, c.cast(c.pointer(text), _P), 0x40, descriptor, None)
            handle = _P()
            status = n.NtCreateDirectoryObject(c.byref(handle), 0xF000F, c.byref(attributes))
            if status:
                raise OSError(status, f"making {path} failed ({status:#x})")
            made.append(handle)
    return made


def main(folder: str) -> int:  # pragma: no cover - Windows only
    # Only the account itself can write here, not what it runs in the box.
    with open(os.path.join(folder, "status"), "w", encoding="utf-8") as status:
        try:
            with open(os.path.join(folder, "run.json"), encoding="utf-8") as handle:
                spec = json.load(handle)
            api = Api()
            api.k.SetErrorMode(0x8003)
            _close_profile(api)
            private = private_to(spec["group"], spec["identities"][-1])
            box = _box_token(api, spec["identities"], private)
            names = _own_names(api, spec["shared_names"], private)  # gone when this process is
            startup, started = StartupInfo(), ProcessInformation()
            startup.cb = c.sizeof(startup)
            startup.desktop = _own_desktop(api, private)
            startup.flags = 0x100
            startup.stdin, startup.stdout, startup.stderr = (api.k.GetStdHandle(number & 0xFFFFFFFF) for number in (-10, -11, -12))
            for item in {startup.stdin, startup.stdout, startup.stderr}:
                api.k.SetHandleInformation(item, 1, 1)
            rights = SecurityAttributes(c.sizeof(SecurityAttributes), api.descriptor(private)[0], 0)
            line = c.create_unicode_buffer(subprocess.list2cmdline(spec["argv"]))
            check(
                api.a.CreateProcessAsUserW(
                    box, spec["argv"][0], line, c.byref(rights), c.byref(rights), 1, 0x400 | 0x08000000, environment_block(spec["environment"]), spec["cwd"], c.byref(startup), c.byref(started),
                ),
                "starting the command",
            )
        except Exception as exc:  # noqa: BLE001 - reported to the gate, which refuses
            status.write(f"{type(exc).__name__}: {exc}")
            return _FAILED
        status.write("started")
    assert names is not None
    api.k.WaitForSingleObject(started.process, 0xFFFFFFFF)
    code = _D()
    api.k.GetExitCodeProcess(started.process, c.byref(code))
    # The gate ends everything else in the job when this process is gone.
    os._exit(code.value & 0xFFFFFFFF if code.value < 0x80000000 else code.value - 0x100000000)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
