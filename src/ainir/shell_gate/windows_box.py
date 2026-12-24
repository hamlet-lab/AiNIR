"""The outer half of the Windows box: accounts, access lists, network filter.

Windows has no program like bubblewrap.  What it does have, and what holds
for every process whatever it does, is the account a process runs as.  So the
box is an account of its own:

* **files**: the account has no right to anybody's home folder, and the gate
  denies it every folder that Windows would show to all accounts.  A run gets
  its workspace by access lists that name the account *and* that workspace
  (see :mod:`ainir.shell_gate.windows_runner` for why both);
* **network**: a filter in Windows' own firewall engine lets every account
  connect and bind except this one.  It names the account, not the program,
  and a process cannot shed its account;
* **the rest**: a lower integrity level, a separate window station and a job
  that ends everything the command started.

Making the account and the filter takes an administrator once
(``ainir shell box-setup``).  Running commands does not.

A second account without the filter runs the commands that the signed
configuration lets use the network.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes as c
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterable, Iterator, Mapping, Sequence
import uuid

from . import windows_runner
from .trees import remove_tree
from .windows_runner import INTEGRITY_LEVEL, Api, ProcessInformation, StartupInfo, check, declare, environment_block

SETUP_VERSION = 1
# Rights, as the access list of a file names them.
READ = 0x1200A9          # read and execute
MODIFY = 0x1301BF        # read, write, execute, delete
PASS = 0x1000A0          # see that a folder exists and go through it
CHANGE = 0x0D0156        # write, append, attributes, delete, change the list or the owner
TAKE_AWAY = 0x0D0040     # delete or rename, change the list or the owner
FULL = 0x1F01FF
_COMMENT = "AiNIR box: runs commands AiNIR could not prove"
_SPACE = uuid.UUID("6f2ae1a4-6f0d-4a53-9d0c-0c1f4e3c1a57")
_CONNECT = {
    "connect4": "c38d57d1-05a7-4c33-904f-7fbceee60e82", "connect6": "4a72393b-319f-44bc-84c3-ba54dcb3b6b4",
    "bind4": "1247d66d-0b60-4a15-8d44-7155d0f53a0c", "bind6": "55a650e1-5f0a-4eca-a653-88f53b26aa8c",
}


class WindowsBoxError(OSError):
    """Windows refused a step; nothing was started."""


_API: Any = None


def api() -> Any:  # pragma: no cover - Windows only
    global _API
    if _API is None:
        if sys.platform != "win32":
            raise WindowsBoxError("this box exists only on Windows")
        _API = Api()
        _extend(_API)
    return _API


def _extend(it: Any) -> None:  # pragma: no cover - Windows only
    P, D, H, S, I = c.c_void_p, c.c_uint32, c.c_void_p, c.c_wchar_p, c.c_int
    PP, PD = c.POINTER(P), c.POINTER(D)
    a, k = it.a, it.k
    it.n = n = c.WinDLL("netapi32")
    it.crypt = crypt = c.WinDLL("crypt32", use_last_error=True)
    declare(a.SetKernelObjectSecurity, I, H, D, P)
    declare(a.ConvertToAutoInheritPrivateObjectSecurity, I, P, P, PP, P, c.c_ubyte, P)
    declare(a.CreatePrivateObjectSecurityEx, I, P, P, PP, P, I, D, H, P)
    declare(a.DestroyPrivateObjectSecurity, I, PP)
    declare(a.LookupAccountNameW, I, S, S, P, PD, P, PD, PD)
    declare(a.CreateProcessWithLogonW, I, S, S, S, D, S, P, D, P, S, P, P)
    declare(a.LsaOpenPolicy, D, P, P, D, PP)
    declare(a.LsaAddAccountRights, D, P, P, P, D)
    declare(a.LsaClose, D, P)
    declare(k.CreateJobObjectW, H, P, S)
    declare(k.SetInformationJobObject, I, H, I, P, D)
    declare(k.AssignProcessToJobObject, I, H, H)
    declare(k.TerminateJobObject, I, H, D)
    declare(k.ResumeThread, D, H)
    declare(k.GetDriveTypeW, D, S)
    declare(k.GetVolumeInformationW, I, S, P, D, P, P, PD, P, D)
    declare(k.LockFileEx, I, H, D, D, D, D, P)
    declare(crypt.CryptProtectData, I, P, S, P, P, P, D, P)
    declare(crypt.CryptUnprotectData, I, P, P, P, P, P, D, P)
    declare(n.NetUserAdd, D, S, D, P, PD)
    declare(n.NetUserSetInfo, D, S, S, D, P, PD)
    declare(n.NetUserGetInfo, D, S, S, D, PP)
    declare(n.NetUserDel, D, S, S)
    declare(n.NetApiBufferFree, D, P)
    declare(n.NetLocalGroupAdd, D, S, D, P, PD)
    declare(n.NetLocalGroupAddMembers, D, S, S, D, P, D)
    declare(n.NetLocalGroupDel, D, S, S)


# -- access lists ---------------------------------------------------------------


def split_entries(text: str) -> tuple[str, list[str]]:
    """``D:PAI(A;..)(D;..)`` as ``("PAI", ["(A;..)", "(D;..)"])``."""

    body = text.partition("D:")[2]
    start = body.find("(")
    flags, rest = (body, "") if start < 0 else (body[:start], body[start:])
    entries: list[str] = []
    depth = begun = 0
    for position, character in enumerate(rest):
        if character == "(":
            if depth == 0:
                begun = position
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                entries.append(rest[begun:position + 1])
    return flags, entries


def edit_entries(entries: Sequence[str], wanted: Mapping[str, Sequence[tuple[str, str, int | str]]]) -> list[str]:
    """Replace the own (not inherited) entries of each SID in ``wanted``.

    Windows reads a list from the top, so refusals come first, and inherited
    entries last.
    """

    def field(entry: str, number: int) -> str:
        return entry[1:-1].split(";")[number]

    own = [item for item in entries if "ID" not in _pairs(field(item, 1))]
    inherited = [item for item in entries if "ID" in _pairs(field(item, 1))]
    own = [item for item in own if field(item, 5) not in wanted]
    new = [f"({kind};{flags};{mask if isinstance(mask, str) else hex(mask)};;;{sid})" for sid, items in wanted.items() for kind, flags, mask in items]
    denied = [item for item in [*new, *own] if field(item, 0).endswith("D")]
    return [*denied, *[item for item in [*new, *own] if item not in denied], *inherited]


def _pairs(flags: str) -> list[str]:
    return [flags[index:index + 2] for index in range(0, len(flags), 2)]


_MARK = f"(ML;OICI;NW;;;S-1-16-{INTEGRITY_LEVEL})"


class _Guarded:  # pragma: no cover - Windows only
    """The access list and integrity label of one file, folder or link."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._handle = api().open_guarded(path, 0x20000)  # only read: not everybody may change it, or needs to

    def __enter__(self) -> "_Guarded":
        return self

    def __exit__(self, *_: Any) -> None:
        api().k.CloseHandle(self._handle)

    def read(self) -> tuple[Any, str, list[str], str]:
        """The descriptor itself; then the flags and entries of its list, and its label."""

        found = api().descriptor_of(self._handle)
        return found, *split_entries(api().descriptor_text(found, 4)), api().descriptor_text(found, 0x10)

    def write(self, flags: str, entries: Sequence[str] | None, label: str | None) -> None:
        # AR asks Windows to keep the AI flag; without it the flag is lost.
        control = "".join(item for item in ("P", "AR", "AI") if item in flags or (item == "AR" and "AI" in flags))
        text = ("" if entries is None else f"D:{control}{''.join(entries)}") + ("" if label is None else f"S:{'ARAI' if label else ''}{label}")
        what = (0 if entries is None else 4) | (0 if label is None else 0x10)
        descriptor, _ = api().descriptor(text)
        try:
            handle = api().open_guarded(self.path, (0 if entries is None else 0x40000) | (0 if label is None else 0x80000))
            try:
                check(api().a.SetKernelObjectSecurity(handle, what, descriptor), f"changing who may open {self.path}")
            finally:
                api().k.CloseHandle(handle)
        finally:
            api().k.LocalFree(descriptor)


_NO_LIST = "NO_ACCESS_CONTROL"  # Windows' text for "open to everybody, there is no list"


def handed_down(entries: Sequence[str], sids: Iterable[str], *, folder: bool) -> list[str]:
    """What a file or folder inside gets from the own entries of ``sids``."""

    sids, found = set(sids), []
    for item in entries:
        fields = item[1:-1].split(";")
        flags = _pairs(fields[1])
        if "ID" not in flags and fields[5] in sids and ("CI" if folder else "OI") in flags:
            found.append(f"({fields[0]};{'OICIID' if folder else 'ID'};{';'.join(fields[2:])})")
    return found


def inherit(entries: Sequence[str], old: Sequence[str], new: Sequence[str], order: Sequence[str] | None = None) -> list[str]:
    """``entries`` of a file after a folder above hands down ``new`` in place
    of ``old``.  Every other entry stays as it is.  ``order`` is all that a new
    file there would inherit: what comes from a nearer folder comes first, and
    Windows stops at the first entry that decides."""

    own = [item for item in entries if "ID" not in _pairs(item[1:-1].split(";")[1])]
    inherited = [item for item in entries if "ID" in _pairs(item[1:-1].split(";")[1])]
    for item in old:
        if item not in new and item in inherited:
            inherited.remove(item)
    place, missing = 0, list(new)
    for item in new if order is None else order:
        if item in missing:
            missing.remove(item)
            if inherited[place:place + 1] != [item]:
                if item in old and item in inherited:
                    inherited.remove(item)
                inherited.insert(place, item)
            place += 1
        elif item in inherited[place:]:
            place = inherited.index(item, place) + 1
    return [*own, *missing, *inherited]


_RIGHTS = (c.c_uint32 * 4)(0x120089, 0x120116, 0x1200A0, FULL)  # what read, write, execute and all mean for a file


def _marked(above: Any, own: Any, folder: bool) -> list[str]:  # pragma: no cover - Windows only
    """Most files on a Windows drive do not say which of their entries came
    from the folder above.  Windows can tell by comparing the two."""

    it, found = api(), c.c_void_p()
    check(it.a.ConvertToAutoInheritPrivateObjectSecurity(above, own, c.byref(found), None, folder, _RIGHTS), "finding the inherited entries")
    try:
        return split_entries(it.descriptor_text(found, 4))[1]
    finally:
        it.a.DestroyPrivateObjectSecurity(c.byref(found))


def _order(entries: Sequence[str], new: Sequence[str], folder: bool) -> list[str]:  # pragma: no cover - Windows only
    """What Windows lets a new file or folder inherit from ``entries``, among
    which are the ones that become ``new``."""

    def handed(item: str) -> bool:
        return bool({"OI", "CI"} & set(_pairs(item[1:-1].split(";")[1])))

    sids = {item[1:-1].split(";")[5] for item in new}
    ours = [number for number, item in enumerate(entries) if handed(item) and item[1:-1].split(";")[5] in sids]
    if not ours or not any(handed(item) and item[1:-1].split(";")[5] not in sids for item in entries[:ours[-1]]):
        return list(new)
    it, found = api(), c.c_void_p()
    above, _ = it.descriptor(f"D:ARAI{''.join(entries)}")
    token = it.own_token(8)
    try:
        # 0x1: mark what is inherited.  0x18: this makes nothing, so no checks.
        check(it.a.CreatePrivateObjectSecurityEx(above, None, c.byref(found), None, folder, 0x19, token, _RIGHTS), "finding what a file inherits")
        try:
            return split_entries(it.descriptor_text(found, 4))[1]
        finally:
            it.a.DestroyPrivateObjectSecurity(c.byref(found))
    finally:
        it.k.CloseHandle(token)
        it.k.LocalFree(above)


def _as_windows_writes(entries: Sequence[str]) -> list[str]:  # pragma: no cover - Windows only
    descriptor, _ = api().descriptor(f"D:{''.join(entries)}")
    try:
        return split_entries(api().descriptor_text(descriptor, 4))[1]
    finally:
        api().k.LocalFree(descriptor)


def set_access(path: str, wanted: Mapping[str, Sequence[tuple[str, str, int | str]]], *, label: bool | None = None) -> bool:  # pragma: no cover - Windows only
    """Give ``path`` exactly these own entries for these SIDs, and with
    ``label`` the box's integrity level (``False`` takes it away), and hand
    them down to everything inside.  Returns whether anything had to change.

    Windows has a call that hands entries down, and icacls uses it.  It works
    out the whole list of every file anew, and on some versions of Windows that
    left other people's inherited entries doubled as the file's own.  This
    changes only the entries in ``wanted``."""

    def plan() -> tuple[list[str], dict[bool, tuple[list[str], list[str]]]]:
        after = _as_windows_writes(edit_entries(entries, wanted))
        return after, {folder: (handed_down(entries, wanted, folder=folder), handed_down(after, wanted, folder=folder)) for folder in (False, True)}

    with _Guarded(path) as top:
        found, flags, entries, mark = top.read()
        if flags.endswith(_NO_LIST):
            raise WindowsBoxError(f"{path} has no access list, so everybody may change it")
        relabel = label is not None and label != (_MARK in mark)
        changed, pairs = plan()
        if changed == entries and not relabel:
            return False
        below = os.path.isdir(path) and (relabel or any(old != new for old, new in pairs.values()))
        if below and "AI" not in flags:
            above = os.path.dirname(path)
            if above != path and not flags.startswith("P"):
                with contextlib.suppress(OSError):  # then all entries count as the folder's own
                    handle = api().open_guarded(above, 0x20000)
                    try:
                        entries = _marked(api().descriptor_of(handle), found, True)
                    finally:
                        api().k.CloseHandle(handle)
            flags += "AI"  # from now on, Windows marks what new files inherit
            changed, pairs = plan()
        # The folder itself comes last: a run that is cut off starts again.
        orders = {folder: _order(changed, new, folder) for folder, (_, new) in pairs.items()} if below else {}
        seen = _hand_down(path, found, pairs, orders, label if relabel else None, set()) if below else set()
        top.write(flags, changed, (_MARK if label else "") if relabel else None)
        if below:
            _hand_down(path, found, pairs, orders, label if relabel else None, seen)  # what was made in it meanwhile
    return True


def _hand_down(
    top: str, above: Any, pairs: Mapping[bool, tuple[list[str], list[str]]], orders: Mapping[bool, list[str]], label: bool | None, seen: set[str],
) -> set[str]:  # pragma: no cover - Windows only
    """Every folder is changed before it is listed, so a file made meanwhile
    either is in the listing or already has the entries.  ``above`` is the
    descriptor that ``top`` had, ``orders`` what its files will inherit.
    Returns the names in ``top``."""

    names: set[str] = set()
    waiting = [(top, above, True, orders)]
    while waiting:
        parent, above, listed, orders = waiting.pop()
        try:
            with os.scandir(parent) as found:
                items = list(found)
        except OSError:
            continue  # closed to us, or gone
        for item in items:
            if parent == top:
                names.add(item.name)
                if item.name in seen:
                    continue
            with contextlib.suppress(OSError):  # not ours to change, or gone
                about = item.stat(follow_symlinks=False)
                folder = bool(about.st_file_attributes & 0x10)  # type: ignore[attr-defined]
                own, entries, inside = _take(item.path, folder, above, *pairs[folder], orders[folder], label, listed)
                # A link stands for another place, which has its own list.
                if folder and not about.st_reparse_tag & 0x20000000 and (inside or label is not None):  # type: ignore[attr-defined]
                    waiting.append((item.path, own, inside, {kind: _order(entries, new, kind) if inside else new for kind, (_, new) in pairs.items()}))
    return names


def _take(
    path: str, folder: bool, above: Any, old: Sequence[str], new: Sequence[str], order: Sequence[str], label: bool | None, listed: bool,
) -> tuple[Any, list[str], bool]:  # pragma: no cover - Windows only
    """Returns the descriptor ``path`` had, the entries it has now, and
    whether what is inside takes entries from above, too."""

    with _Guarded(path) as file:
        found, flags, entries, mark = file.read()
        inside = listed and not flags.startswith("P") and not flags.endswith(_NO_LIST)
        changed = None
        if inside and old != new:
            if "AI" not in flags:
                flags, entries = flags + "AI", _marked(above, found, folder)
            changed = inherit(entries, old, new, order)
        given = _MARK.replace("OICI", "OICIID" if folder else "ID")
        relabel = None
        if label and "(ML;" not in mark:
            relabel = given
        elif label is False and given in mark:
            relabel = ""
        if changed == entries:
            changed = None
        if changed is not None or relabel is not None:
            file.write(flags, changed, relabel)
    return found, entries if changed is None else changed, inside


def close_moved(path: str, workspace: str) -> None:  # pragma: no cover - Windows only
    """What is moved out of a workspace takes the workspace's entries along.
    Take them back, or the next box could still change it."""

    state = load_state()
    if state is None:
        return
    ours = [str(state["group_sid"]), *given_to(state["seed"], workspace)]
    _, entries = split_entries(api().security_text(workspace, 4))
    pairs: dict[bool, tuple[list[str], list[str]]] = {folder: (handed_down(entries, ours, folder=folder), []) for folder in (False, True)}
    about = os.lstat(path)
    folder = bool(about.st_file_attributes & 0x10)  # type: ignore[attr-defined]
    handle = api().open_guarded(workspace, 0x20000)
    try:
        above = api().descriptor_of(handle)
    finally:
        api().k.CloseHandle(handle)
    found, _, inside = _take(path, folder, above, *pairs[folder], [], False, True)
    if folder and inside and not about.st_reparse_tag & 0x20000000:  # type: ignore[attr-defined]
        _hand_down(path, found, pairs, {False: [], True: []}, False, set())


# -- what setup leaves behind -----------------------------------------------------


def state_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(base) / "AiNIR" / "box.json"


def names_for(user_sid: str) -> dict[str, str]:
    """Each person on the computer gets their own accounts, so the box of one
    cannot open the workspaces of another."""

    tag = hashlib.sha256(user_sid.encode()).hexdigest()[:6]
    return {"offline": f"AinirBox-{tag}", "online": f"AinirNet-{tag}", "group": f"AinirBoxes-{tag}"}


def load_state() -> dict[str, Any] | None:
    try:
        state = json.loads(state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return state if isinstance(state, dict) and state.get("version") == SETUP_VERSION else None


def identity(seed: str, *parts: str) -> str:
    """A SID nobody has, standing for one folder or one run."""

    digest = hashlib.sha256("\0".join([seed, *parts]).encode()).digest()
    numbers = [int.from_bytes(digest[index:index + 4], "big") for index in (0, 4, 8)]
    return "S-1-5-21-" + "-".join(str(number) for number in numbers) + "-" + str(100000 + int.from_bytes(digest[12:15], "big"))


class Opened:
    """Every path that was given an entry for the box, written down *before*
    it is given, so that undoing setup does not have to search or guess.  A
    line carries the seed of its setup, because each setup has its own; one
    without a seed is a folder that holds only the gate's boxes."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._known = {(seed, os.path.normcase(item)) for seed, item in self._lines()}

    def _lines(self) -> list[tuple[str, str]]:
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []
        found: dict[tuple[str, str], None] = {}
        for line in lines:
            try:
                item = json.loads(line)
                found[str(item["seed"]), str(item["path"])] = None
            except (ValueError, KeyError, TypeError):  # a line that a crash cut short: nothing was given yet
                continue
        return list(found)

    def read(self) -> list[tuple[str, str]]:
        return [(seed, path) for seed, path in self._lines() if seed]

    def boxes(self) -> list[str]:
        return [path for seed, path in self._lines() if not seed]

    def add(self, seed: str, path: str) -> None:
        if (seed, os.path.normcase(path)) in self._known:
            return
        # The empty line ends one that a crash may have cut short.
        with self.path.open("a", encoding="utf-8") as file:
            file.write("\n" + json.dumps({"seed": seed, "path": path}) + "\n")
            file.flush()
            os.fsync(file.fileno())
        self._known.add((seed, os.path.normcase(path)))


def opened_path() -> Path:
    return state_path().with_name("opened.jsonl")


def given_to(seed: str, path: str) -> tuple[str, str, str]:
    """The identities that may have an entry on ``path``: every box, and the
    boxes that read or write this workspace."""

    key = os.path.normcase(path)
    return identity(seed, "every box"), identity(seed, "read", key), identity(seed, "write", key)


def close_again(opened: Opened, group_sid: str) -> list[str]:  # pragma: no cover - Windows only
    """Take back every entry that was given.  Only entries of the group and of
    identities worked out here go, whatever the file says, so it cannot be used
    to change another account's rights.  Returns what could not be changed."""

    left = []
    for seed, path in opened.read():
        ours = {*given_to(seed, path), *([group_sid] if group_sid else [])}
        try:
            # Changing a label takes a right that not every owner has, so ask only where there is one.
            set_access(path, {sid: [] for sid in ours}, label=False if _MARK in api().security_text(path, 0x10) else None)
        except OSError as exc:
            if os.path.lexists(path):
                left.append(f"{path}: {exc}")
    return left


# -- one run ----------------------------------------------------------------------


@functools.lru_cache(maxsize=1)
def system_folders() -> tuple[str, ...]:  # pragma: no cover - Windows only
    """Windows and Program Files, from Windows itself and not from variables."""

    import winreg

    found = []
    for path, names in (
        (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", ("SystemRoot",)),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion", ("ProgramFilesDir", "ProgramFilesDir (x86)", "ProgramFilesDir (Arm)")),
    ):
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            for name in names:
                with contextlib.suppress(OSError):
                    found.append(os.path.realpath(winreg.QueryValueEx(key, name)[0]))
    return tuple(found)


def _inside(path: str, folder: str) -> bool:
    path, folder = os.path.normcase(path), os.path.normcase(folder)
    return path == folder or path.startswith(folder.rstrip("\\/") + os.sep)


class Access:  # pragma: no cover - Windows only
    """Opens the folders of one run, and remembers the run's identities.

    ``own`` is the gate's folder for boxes.  It goes as a whole when setup is
    undone, so what is given inside it is not written down."""

    def __init__(self, state: Mapping[str, Any], opened: Opened, own: str | None = None) -> None:
        self.state = state
        self.opened, self.own = opened, own
        if own is not None:
            opened.add("", own)
        self.group = str(state["group_sid"])
        self.common = identity(state["seed"], "every box")
        self.identities = [self.common]
        self.shared_names: list[str] = []  # where Git Bash keeps what its programs share

    def folder(self, path: str, *, write: bool) -> None:
        """A workspace: open to a run that has this folder's identity."""

        _, reader, writer = given_to(self.state["seed"], path)
        self._set(path, {self.group: [("A", "OICI", MODIFY)], reader: [("A", "OICI", READ)], writer: [("A", "OICI", MODIFY)]}, label=True)
        self.identities.append(writer if write else reader)
        self._way_to(path)

    def _set(self, path: str, wanted: Mapping[str, Sequence[tuple[str, str, int | str]]], *, label: bool | None = None) -> None:
        if self.own is None or not _inside(path, self.own):
            self.opened.add(self.state["seed"], path)
        set_access(path, wanted, label=label)

    def tools(self, path: str) -> None:
        """A folder every box may read."""

        if any(_inside(path, item) for item in system_folders()):
            return
        flags = "OICI" if os.path.isdir(path) else ""
        self._set(path, {self.group: [("A", flags, READ)], self.common: [("A", flags, READ)]})
        self._way_to(path)

    def _way_to(self, path: str) -> None:
        """Programs look at every folder on the way to a file.  They may see
        that it is there, not what is in it."""

        parent = os.path.dirname(path)
        while parent != os.path.dirname(parent):
            with contextlib.suppress(OSError):  # not ours to change: then Windows shows it, or it stays closed
                if not self._has_own(parent):
                    entry = [("A", "", PASS)]
                    self._set(parent, {self.common: entry, **({} if self._allowed(parent) else {self.group: [*self._allowed(parent, "D"), *entry]})})
            parent = os.path.dirname(parent)

    def _has_own(self, path: str) -> bool:
        _, entries = split_entries(api().security_text(path, 4))
        return any(item.endswith(f";{self.common})") for item in entries)

    def keep(self, path: str) -> None:
        """The box may read this, never change it."""

        self._set(path, {self.group: [("D", "OICI" if os.path.isdir(path) else "", CHANGE), *self._allowed(path)]})

    def pin(self, path: str) -> None:
        """The box may change what is in this folder, not move the folder."""

        self._set(path, {self.group: [("D", "", TAKE_AWAY), *self._allowed(path)]})

    def _allowed(self, path: str, wanted: str = "A") -> list[tuple[str, str, int | str]]:
        """Keep what the group was given here itself, for example because the
        folder is a workspace too."""

        _, entries = split_entries(api().security_text(path, 4))
        found: list[tuple[str, str, int | str]] = []
        for item in entries:
            kind, flags, mask, _, _, sid = item[1:-1].split(";")[:6]
            if sid == self.group and kind == wanted and "ID" not in _pairs(flags):
                found.append((kind, flags, mask))
        return found


class Process:  # pragma: no cover - Windows only
    """A started run.  Everything in it ends when this is closed, or when the
    gate itself ends, however it ends."""

    def __init__(self, handle: Any, job: Any, folder: Path) -> None:
        self._handle, self._job, self._folder = handle, job, folder

    def wait(self, timeout: float | None = None) -> int:
        it = api()
        until = None if timeout is None else time.monotonic() + timeout
        while it.k.WaitForSingleObject(self._handle, 200) == 0x102:  # short waits, so Ctrl+C works
            if until is not None and time.monotonic() > until:
                raise subprocess.TimeoutExpired("the box", timeout or 0)
        code = c.c_uint32()
        check(it.k.GetExitCodeProcess(self._handle, c.byref(code)), "GetExitCodeProcess")
        try:
            status = (self._folder / "status").read_text(encoding="utf-8")
        except OSError:
            status = ""
        if status != "started":
            raise WindowsBoxError(f"the box did not start: {status or f'exit code {code.value:#x}'}")
        return int(code.value)

    def kill(self) -> None:
        api().k.TerminateJobObject(self._job, 1)

    def close(self) -> None:
        for item in (self._job, self._handle):
            api().k.CloseHandle(item)


def start(
    argv: Sequence[str], *, access: Access, folder: str, cwd: str, environment: Mapping[str, str], network: bool = False,
    stdin: Any = None, stdout: Any = None, stderr: Any = None,
) -> Process:  # pragma: no cover - Windows only
    """Run ``argv`` in the box.  ``folder`` is this run's own folder, which
    the box account may read; ``folder/tmp`` is the command's."""

    it, state, base = api(), access.state, Path(folder)
    own = identity(state["seed"], "run", os.path.normcase(folder))
    temp = base / "tmp"
    temp.mkdir(exist_ok=True)
    set_access(str(temp), {access.group: [("A", "OICI", MODIFY)], own: [("A", "OICI", MODIFY)]}, label=True)
    access._way_to(str(temp))
    status = base / "status"
    status.write_text("", encoding="utf-8")
    set_access(str(status), {access.group: [("A", "", MODIFY)]})
    spec = {"argv": list(argv), "cwd": cwd, "environment": dict(environment), "identities": [*access.identities, own], "group": access.group, "shared_names": access.shared_names}
    (base / "run.json").write_text(json.dumps(spec), encoding="utf-8")
    shutil.copyfile(windows_runner.__file__, base / "runner.py")
    for name in ("run.json", "runner.py"):
        set_access(str(base / name), {access.group: [("A", "", READ)]})
    python = base_python()
    try:
        access.tools(os.path.dirname(python))
    except OSError as exc:
        raise WindowsBoxError(f"the box account may not use the Python in {os.path.dirname(python)}; run 'ainir shell box-setup' again ({exc})") from exc
    account = state["accounts"]["online" if network else "offline"]

    close_desktop(access.common)
    startup, started = StartupInfo(), ProcessInformation()
    startup.cb, startup.flags = c.sizeof(startup), 0x100
    with _handles(stdin, stdout, stderr) as streams:
        startup.stdin, startup.stdout, startup.stderr = streams
        line = c.create_unicode_buffer(subprocess.list2cmdline([python, "-I", "-S", "-B", str(base / "runner.py"), folder]))
        job = _job(it)
        try:
            # 0x4: do not run yet.  0x400: the environment is Unicode.
            check(
                it.a.CreateProcessWithLogonW(
                    account["name"], ".", _unprotect(account["password"]), 1, python, line, 0x4 | 0x400 | 0x08000000,
                    environment_block(dict(environment)), os.path.dirname(python), c.byref(startup), c.byref(started),
                ),
                "starting the box account",
            )
            try:
                check(it.k.AssignProcessToJobObject(job, started.process), "AssignProcessToJobObject")
                if it.k.ResumeThread(started.thread) == 0xFFFFFFFF:
                    raise WindowsBoxError(c.get_last_error(), "ResumeThread failed")
            except OSError:
                it.k.TerminateProcess(started.process, 1)
                it.k.CloseHandle(started.process)
                raise
            finally:
                it.k.CloseHandle(started.thread)
        except OSError:
            it.k.CloseHandle(job)
            raise
    return Process(started.process, job, base)


def close_desktop(identity_sid: str) -> None:  # pragma: no cover - Windows only
    """Starting a program under another account opens this session's desktop
    to that account, and with it the clipboard.  Refuse the identity that every
    box has, before the first one starts; the runner does not have it."""

    it, u = api(), c.WinDLL("user32", use_last_error=True)
    P, D = c.c_void_p, c.c_uint32
    declare(u.GetProcessWindowStation, P)
    declare(u.GetThreadDesktop, P, D)
    declare(u.GetUserObjectSecurity, c.c_int, P, P, P, D, P)
    declare(u.SetUserObjectSecurity, c.c_int, P, P, P)
    declare(u.OpenDesktopW, P, c.c_wchar_p, D, c.c_int, D)
    declare(u.OpenWindowStationW, P, c.c_wchar_p, c.c_int, D)
    declare(u.GetUserObjectInformationW, c.c_int, P, c.c_int, P, D, P)
    what = D(4)

    def named(handle: Any) -> str:
        name = c.create_unicode_buffer(256)
        check(u.GetUserObjectInformationW(handle, 2, name, c.sizeof(name), None), "naming the desktop")
        return name.value

    rights = 0x60000 | 0x1  # read and change the list
    station = check(u.OpenWindowStationW(named(u.GetProcessWindowStation()), 0, 0x60000), "opening the window station")
    desktop = check(u.OpenDesktopW(named(u.GetThreadDesktop(it.k.GetCurrentThreadId())), 0, 0, rights), "opening the desktop")
    for handle, everything in ((station, 0xF037F), (desktop, 0xF01FF)):
        size = D()
        u.GetUserObjectSecurity(handle, c.byref(what), None, 0, c.byref(size))
        found = c.create_string_buffer(size.value)
        check(u.GetUserObjectSecurity(handle, c.byref(what), found, size, c.byref(size)), "reading who may use the desktop")
        text = P()
        check(it.a.ConvertSecurityDescriptorToStringSecurityDescriptorW(found, 1, 4, c.byref(text), None), "reading who may use the desktop")
        flags, entries = split_entries(c.wstring_at(text))
        it.k.LocalFree(text)
        refusal = f"(D;;{hex(everything)};;;{identity_sid})"
        if entries[:1] == [refusal]:
            continue
        descriptor, _ = it.descriptor(f"D:{flags}{refusal}{''.join(item for item in entries if item != refusal)}")
        check(u.SetUserObjectSecurity(handle, c.byref(what), descriptor), "closing the desktop to the box")
        it.k.LocalFree(descriptor)
    declare(u.CloseWindowStation, c.c_int, P)
    declare(u.CloseDesktop, c.c_int, P)
    u.CloseDesktop(desktop)
    u.CloseWindowStation(station)


def own_git(root: str, cache: Path, folder: str, access: Access) -> str:  # pragma: no cover - Windows only
    """Git Bash for one run, at a path nobody else uses.

    All programs of Git Bash that were installed to the same path share
    memory, the person's own shells included, and Windows rightly keeps the
    box out of theirs.  So its ``usr\\bin`` is copied once, each run gets hard
    links to that copy, and the rest are junctions to the installed Git."""

    import _winapi

    library = os.stat(os.path.join(root, "usr", "bin", "msys-2.0.dll"))
    mark = hashlib.sha256(f"{os.path.normcase(root)} {library.st_size} {library.st_mtime_ns}".encode()).hexdigest()[:12]
    copy = cache / f"git-{mark}"
    if not copy.is_dir():
        making = Path(tempfile.mkdtemp(prefix="making-", dir=cache))
        shutil.copytree(os.path.join(root, "usr", "bin"), making / "bin")
        access.tools(str(making))
        for old in cache.glob("git-*"):
            remove_tree(old, ignore_errors=True)
        try:
            os.rename(making, copy)
        except OSError:  # another run made it meanwhile
            remove_tree(making, ignore_errors=True)
    os.mkdir(folder)
    access.tools(folder)
    for name in os.listdir(root):
        if name != "usr" and os.path.isdir(os.path.join(root, name)):
            _winapi.CreateJunction(os.path.join(root, name), os.path.join(folder, name))
    os.mkdir(os.path.join(folder, "usr"))
    for name in os.listdir(os.path.join(root, "usr")):
        if name != "bin" and os.path.isdir(os.path.join(root, "usr", name)):
            _winapi.CreateJunction(os.path.join(root, "usr", name), os.path.join(folder, "usr", name))
    source = str(copy / "bin")
    for parent, _, names in os.walk(source):
        target = os.path.join(folder, "usr", "bin", os.path.relpath(parent, source))
        os.makedirs(target, exist_ok=True)
        for name in names:
            os.link(os.path.join(parent, name), os.path.join(target, name))
    library_path = os.path.join(folder, "usr", "bin", "msys-2.0.dll")
    access.shared_names.append(shared_name(library_path, Path(library_path).read_bytes()))
    return folder


def shared_name(path: str, library: bytes) -> str:
    """The name under which the programs of one Git Bash find each other: the
    library's version and a hash of the path it was loaded from."""

    value = 0
    for character in "\\??\\" + path:
        value = (ord(character.upper()) + (value << 6) + (value << 16) - value) & 0xFFFFFFFFFFFFFFFF
    version = re.search(rb"msys-2\.0S\d+", library)
    return f"{version.group().decode() if version else 'msys-2.0S5'}-{value:016x}"


def base_python() -> str:
    """The interpreter itself, not a virtual environment's launcher."""

    return os.path.join(os.path.realpath(sys.base_prefix), "python.exe")


def _job(it: Any) -> Any:  # pragma: no cover - Windows only
    class Basic(c.Structure):
        _fields_ = [
            ("process_time", c.c_int64), ("job_time", c.c_int64), ("flags", c.c_uint32), ("minimum", c.c_size_t), ("maximum", c.c_size_t),
            ("processes", c.c_uint32), ("affinity", c.c_size_t), ("priority", c.c_uint32), ("scheduling", c.c_uint32),
        ]

    class Extended(c.Structure):
        _fields_ = [("basic", Basic), ("io", c.c_uint64 * 6), ("memory", c.c_size_t * 4)]

    job = check(it.k.CreateJobObjectW(None, None), "CreateJobObject")
    limits = Extended()
    limits.basic.flags = 0x2000  # end everything when the job is closed
    check(it.k.SetInformationJobObject(job, 9, c.byref(limits), c.sizeof(limits)), "SetInformationJobObject")
    return job


@contextlib.contextmanager
def _handles(*streams: Any) -> Iterator[list[Any]]:  # pragma: no cover - Windows only
    import msvcrt

    it, opened, result = api(), [], []
    try:
        for number, stream in zip((-10, -11, -12), streams):
            handle = None
            if stream is None:
                handle = it.k.GetStdHandle(number & 0xFFFFFFFF)
                if handle in (None, 0, c.c_void_p(-1).value):
                    stream = subprocess.DEVNULL
            if stream == subprocess.DEVNULL:
                nul = open(os.devnull, "r+b", buffering=0)
                opened.append(nul)
                stream = nul
            if handle in (None, 0, c.c_void_p(-1).value):
                handle = msvcrt.get_osfhandle(stream if isinstance(stream, int) else stream.fileno())
            it.k.SetHandleInformation(handle, 1, 1)
            result.append(handle)
        yield result
    finally:
        for item in opened:
            item.close()


@contextlib.contextmanager
def lock_file(path: Path, *, shared: bool) -> Iterator[bool]:  # pragma: no cover - Windows only
    """The same as ``flock``: gone when its holder is, however that ends."""

    import msvcrt

    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        overlapped = (c.c_uint64 * 4)()
        # 1: fail at once.  2: exclusive.
        done = api().k.LockFileEx(msvcrt.get_osfhandle(fd), 0 if shared else 3, 0, 1, 0, c.byref(overlapped))
        yield bool(done)
    finally:
        os.close(fd)


# -- secrets ------------------------------------------------------------------------


class _Blob(c.Structure):
    _fields_ = [("size", c.c_uint32), ("data", c.c_void_p)]


def _crypt(name: str, data: bytes, flags: int) -> bytes:  # pragma: no cover - Windows only
    it = api()
    buffer = c.create_string_buffer(data, len(data))
    source, result = _Blob(len(data), c.cast(buffer, c.c_void_p)), _Blob()
    check(getattr(it.crypt, name)(c.byref(source), None, None, None, None, flags | 1, c.byref(result)), name)
    try:
        return c.string_at(result.data, result.size)
    finally:
        it.k.LocalFree(result.data)


def _protect(text: str, *, machine: bool = False) -> str:  # pragma: no cover - Windows only
    return base64.b64encode(_crypt("CryptProtectData", text.encode(), 4 if machine else 0)).decode()


def _unprotect(text: str) -> str:  # pragma: no cover - Windows only
    return _crypt("CryptUnprotectData", base64.b64decode(text), 0).decode()


# -- setup: the person's side ---------------------------------------------------------


def make_request(tool_folders: Iterable[str]) -> Path:  # pragma: no cover - Windows only
    """What the administrator's part should do, in a file only this person,
    the system and administrators can read."""

    from ..winacl import current_user_sid, make_private

    folder = state_path().parent
    folder.mkdir(parents=True, exist_ok=True)
    make_private(folder)
    passwords = {kind: _new_password() for kind in ("offline", "online")}
    request = {
        "version": SETUP_VERSION, "user_sid": current_user_sid(), "seed": secrets.token_hex(16), "tools": sorted(set(tool_folders)),
        # The administrator may be another account, so this copy is readable
        # for the computer; the file itself is private and goes away.
        "passwords": {kind: _protect(value, machine=True) for kind, value in passwords.items()},
        "own": {kind: _protect(value) for kind, value in passwords.items()},
    }
    path = folder / f"setup-{secrets.token_hex(8)}.json"
    path.write_text(json.dumps(request), encoding="utf-8")
    return path


def finish_request(path: Path) -> dict[str, Any]:  # pragma: no cover - Windows only
    """Keep what later runs need, once the administrator's part is done."""

    from ..winacl import make_private

    request = json.loads(path.read_text(encoding="utf-8"))
    names = names_for(request["user_sid"])
    sids = {kind: account_sid(name) for kind, name in names.items()}
    missing = [names[kind] for kind, sid in sids.items() if sid is None]
    if missing:
        raise WindowsBoxError(f"the administrator's part did not finish: {', '.join(missing)} is missing")
    state = {
        "version": SETUP_VERSION, "seed": request["seed"], "group_sid": sids["group"],
        "accounts": {kind: {"name": names[kind], "sid": sids[kind], "password": request["own"][kind]} for kind in ("offline", "online")},
    }
    target = state_path()
    temporary = target.with_name(f".{target.name}.{os.getpid()}")
    temporary.write_text(json.dumps(state), encoding="utf-8")
    make_private(temporary)
    os.replace(temporary, target)
    path.unlink()
    return state


def forget() -> list[str]:  # pragma: no cover - Windows only
    """The person's part of undoing setup, after the administrator's: folders
    that only the person may change, then everything AiNIR kept.  Returns what
    could not be changed; the list stays then, for another try."""

    opened = Opened(opened_path())
    left = close_again(opened, str((load_state() or {}).get("group_sid", "")))
    for folder in opened.boxes():
        remove_tree(folder, ignore_errors=True)
    state_path().unlink(missing_ok=True)
    if not left:
        opened_path().unlink(missing_ok=True)
    return left


def is_administrator() -> bool:  # pragma: no cover - Windows only
    return bool(c.WinDLL("shell32").IsUserAnAdmin())


def run_as_administrator(arguments: Sequence[str]) -> int:  # pragma: no cover - Windows only
    """Windows asks the person; returns the exit code."""

    class Execute(c.Structure):
        _fields_ = [
            ("size", c.c_uint32), ("mask", c.c_uint32), ("window", c.c_void_p), ("verb", c.c_wchar_p), ("file", c.c_wchar_p), ("parameters", c.c_wchar_p),
            ("folder", c.c_wchar_p), ("show", c.c_int), ("instance", c.c_void_p), ("list", c.c_void_p), ("class", c.c_wchar_p), ("key", c.c_void_p),
            ("hotkey", c.c_uint32), ("icon", c.c_void_p), ("process", c.c_void_p),
        ]

    info = Execute()
    info.size, info.mask, info.show = c.sizeof(info), 0x40, 1
    info.verb, info.file, info.parameters = "runas", sys.executable, subprocess.list2cmdline(arguments)
    shell = c.WinDLL("shell32", use_last_error=True)
    if not shell.ShellExecuteExW(c.byref(info)):
        code = c.get_last_error()
        raise WindowsBoxError(code, "the administrator prompt was declined" if code == 1223 else f"the administrator prompt did not open (error {code})")
    it = api()
    it.k.WaitForSingleObject(info.process, 0xFFFFFFFF)
    result = c.c_uint32()
    it.k.GetExitCodeProcess(info.process, c.byref(result))
    it.k.CloseHandle(info.process)
    return int(result.value)


def _new_password() -> str:
    return "Aa1!" + secrets.token_urlsafe(32)


def account_sid(name: str) -> str | None:  # pragma: no cover - Windows only
    it = api()
    size, domain, use = c.c_uint32(256), c.c_uint32(256), c.c_uint32()
    sid, where = c.create_string_buffer(256), c.create_unicode_buffer(256)
    if not it.a.LookupAccountNameW(None, f"{os.environ['COMPUTERNAME']}\\{name}", sid, c.byref(size), where, c.byref(domain), c.byref(use)):
        return None
    return it.sid_text(c.addressof(sid))


# -- setup: the administrator's side ----------------------------------------------------


def apply_request(path: Path, say: Any = print) -> None:  # pragma: no cover - Windows only
    """Everything that needs an administrator.  Safe to run again."""

    request = json.loads(path.read_text(encoding="utf-8"))
    if request.get("version") != SETUP_VERSION or not re.fullmatch(r"S-1-[0-9-]+", str(request.get("user_sid"))):
        raise WindowsBoxError("this setup request is from another version of AiNIR")
    names = names_for(request["user_sid"])  # never taken from the file
    say("making two local accounts that nobody can sign in with")
    _local_group(names["group"])
    for kind in ("offline", "online"):
        _account(names[kind], _unprotect(request["passwords"][kind]), names["group"])
    sids = {kind: account_sid(name) for kind, name in names.items()}
    if None in sids.values():
        raise WindowsBoxError("Windows did not make the accounts")
    say(f"blocking the network for {names['offline']}")
    block_network(str(sids["offline"]))
    access = Access({"group_sid": sids["group"], "seed": request["seed"]}, Opened(path.with_name(opened_path().name)))
    for folder in request["tools"]:
        if os.path.isdir(folder):
            try:
                access.tools(os.path.realpath(folder))
            except OSError as exc:
                say(f"cannot open {folder} to the box: {exc}")
    for root, system in fixed_drives():
        if system not in _WITH_LISTS:
            say(f"{root} is {system}, which has no access lists: the box can read what is there")
            continue
        say(f"hiding {root} from the box (Windows does this file by file, so it can take minutes)")
        hide_drive(root, str(sids["group"]))
        say(f"looking for folders on {root} that Windows lets every program write to")
        for folder in close_folders(root, str(sids["group"])):
            say(f"  {folder}")


def _account(name: str, password: str, group: str) -> None:  # pragma: no cover - Windows only
    it = api()

    class User(c.Structure):
        _fields_ = [
            ("name", c.c_wchar_p), ("password", c.c_wchar_p), ("age", c.c_uint32), ("privilege", c.c_uint32), ("home", c.c_wchar_p),
            ("comment", c.c_wchar_p), ("flags", c.c_uint32), ("script", c.c_wchar_p),
        ]

    found = c.c_void_p()
    if it.n.NetUserGetInfo(None, name, 1, c.byref(found)) == 0:
        comment = User.from_address(found.value or 0).comment
        it.n.NetApiBufferFree(found)
        if comment != _COMMENT:
            raise WindowsBoxError(f"there is already an account {name} that AiNIR did not make")
        value = c.c_wchar_p(password)
        status = it.n.NetUserSetInfo(None, name, 1003, c.byref(value), None)
    else:
        # A normal account whose password does not expire and cannot be changed by itself.
        user = User(name, password, 0, 1, None, _COMMENT, 0x1 | 0x40 | 0x200 | 0x10000, None)
        status = it.n.NetUserAdd(None, 1, c.byref(user), None)
    if status:
        raise WindowsBoxError(status, f"cannot make the account {name} (error {status})")
    member = c.c_wchar_p(f"{os.environ['COMPUTERNAME']}\\{name}")
    status = it.n.NetLocalGroupAddMembers(None, group, 3, c.byref(member), 1)
    if status not in (0, 1378):  # already in it
        raise WindowsBoxError(status, f"cannot add {name} to {group} (error {status})")
    _refuse_logons(name)
    import winreg

    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, _HIDDEN_ACCOUNTS, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, 0)


_HIDDEN_ACCOUNTS = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"


def _local_group(name: str) -> None:  # pragma: no cover - Windows only
    class Group(c.Structure):
        _fields_ = [("name", c.c_wchar_p), ("comment", c.c_wchar_p)]

    status = api().n.NetLocalGroupAdd(None, 1, c.byref(Group(name, _COMMENT)), None)
    if status not in (0, 1379, 2223):  # exists
        raise WindowsBoxError(status, f"cannot make the group {name} (error {status})")


def _refuse_logons(name: str) -> None:  # pragma: no cover - Windows only
    """The account can only be started from this computer's desktop session:
    not over the network, not as a service, not as a scheduled task."""

    it = api()

    class Text(c.Structure):
        _fields_ = [("length", c.c_uint16), ("maximum", c.c_uint16), ("text", c.c_wchar_p)]

    attributes = (c.c_uint64 * 6)()
    policy = c.c_void_p()
    status = it.a.LsaOpenPolicy(None, c.byref(attributes), 0x811, c.byref(policy))
    if status:
        raise WindowsBoxError(status, f"LsaOpenPolicy failed ({status:#x})")
    try:
        rights = ["SeDenyNetworkLogonRight", "SeDenyBatchLogonRight", "SeDenyServiceLogonRight", "SeDenyRemoteInteractiveLogonRight"]
        texts = (Text * len(rights))(*[Text(len(item) * 2, len(item) * 2 + 2, item) for item in rights])
        status = it.a.LsaAddAccountRights(policy, it.sid(str(account_sid(name))), texts, len(rights))
        if status:
            raise WindowsBoxError(status, f"LsaAddAccountRights failed ({status:#x})")
    finally:
        it.a.LsaClose(policy)


_WITH_LISTS = ("NTFS", "ReFS")


def fixed_drives() -> list[tuple[str, str]]:  # pragma: no cover - Windows only
    it, found = api(), []
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        root = f"{letter}:\\"
        if it.k.GetDriveTypeW(root) != 3:
            continue
        system = c.create_unicode_buffer(64)
        if it.k.GetVolumeInformationW(root, None, 0, None, None, None, system, 64):
            found.append((root, system.value))
    return found


def hide_drive(root: str, group_sid: str) -> None:  # pragma: no cover - Windows only
    """Folders made directly on a drive are open to every account unless they
    say otherwise.  Refuse the group there.  Windows, Program Files and Users
    have lists of their own and do not inherit this, and a workspace's own
    entries come before inherited ones."""

    set_access(root, {group_sid: [("D", "OICIIO", FULL)]})


def close_folders(root: str, group_sid: str, *, undo: bool = False) -> Iterator[str]:  # pragma: no cover - Windows only
    """A few folders carry a label that lets programs below the box write, and
    grant it to everyone (``ProgramData\\Microsoft\\DeviceSync``).  A command
    could leave something there for the next box or for you.  Refuse the group
    in each, wherever it is.  What only its owner may open needs nothing."""

    refusal = [] if undo else [("D", "OICI", CHANGE)]
    for folder in api().low_folders(root):
        _, entries = split_entries(api().security_text(folder, 4))
        granted = any(item.startswith("(A;") and item[:-1].rpartition(";")[2] in _EVERY_BOX_HAS for item in entries)
        if not granted and group_sid not in "".join(entries):
            continue
        try:
            if set_access(folder, {group_sid: refusal}):
                yield folder
        except OSError as exc:
            yield f"{folder}: {exc}"


# Everyone, Users and RESTRICTED: what the box may use besides its own identities.
_EVERY_BOX_HAS = ("WD", "BU", "RC")


def remove(user_sid: str, opened: Path, say: Any = print) -> None:  # pragma: no cover - Windows only
    """Undo setup: the administrator's part.  ``opened`` is the person's list
    of what was opened, because the administrator may be someone else."""

    it, names = api(), names_for(user_sid)
    offline, group = account_sid(names["offline"]), account_sid(names["group"])
    if group:
        for root, system in fixed_drives():
            if system not in _WITH_LISTS:
                continue
            say(f"showing {root} again")
            set_access(root, {group: []})
            for _folder in close_folders(root, group, undo=True):
                pass
    say("taking back what the box was given in your workspaces and tools")
    close_again(Opened(opened), group or "")  # what is left, the person's part tries again and reports
    if offline:
        unblock_network(offline)
    profile = c.WinDLL("userenv", use_last_error=True)
    import winreg

    for kind in ("offline", "online"):
        sid = account_sid(names[kind])
        if sid:
            profile.DeleteProfileW(c.c_wchar_p(sid), None, None)
            it.n.NetUserDel(None, names[kind])
        with contextlib.suppress(OSError), winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _HIDDEN_ACCOUNTS, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
            winreg.DeleteValue(key, names[kind])
    if group:
        it.n.NetLocalGroupDel(None, names["group"])


# -- the network filter -------------------------------------------------------------------


class _Guid(c.Structure):
    _fields_ = [("bytes", c.c_ubyte * 16)]

    @classmethod
    def of(cls, value: uuid.UUID) -> "_Guid":
        return cls.from_buffer_copy(value.bytes_le)


class _Value(c.Structure):
    _fields_ = [("type", c.c_uint32), ("value", c.c_void_p)]


class _Condition(c.Structure):
    _fields_ = [("field", c.c_uint32 * 4), ("match", c.c_uint32), ("value", _Value)]


class _Display(c.Structure):
    _fields_ = [("name", c.c_wchar_p), ("description", c.c_wchar_p)]


class _Action(c.Structure):
    _fields_ = [("type", c.c_uint32), ("key", _Guid)]


class _Filter(c.Structure):
    _fields_ = [
        ("key", _Guid), ("display", _Display), ("flags", c.c_uint32), ("provider", c.c_void_p), ("data", _Blob), ("layer", _Guid), ("sublayer", _Guid),
        ("weight", _Value), ("count", c.c_uint32), ("conditions", c.c_void_p), ("action", _Action), ("context", c.c_uint64 * 2), ("reserved", c.c_void_p),
        ("id", c.c_uint64), ("effective", _Value),
    ]


class _Sublayer(c.Structure):
    _fields_ = [("key", _Guid), ("display", _Display), ("flags", c.c_uint32), ("provider", c.c_void_p), ("data", _Blob), ("weight", c.c_uint16)]


_PERMIT, _BLOCK = 0x1002, 0x1001


@contextlib.contextmanager
def _engine() -> Iterator[tuple[Any, Any]]:  # pragma: no cover - Windows only
    f = c.WinDLL("fwpuclnt")
    P, D = c.c_void_p, c.c_uint32
    declare(f.FwpmEngineOpen0, D, c.c_wchar_p, D, P, P, c.POINTER(P))
    for name, arguments in {
        "EngineClose0": [P], "TransactionBegin0": [P, D], "TransactionCommit0": [P], "FilterAdd0": [P, P, P, P], "FilterDeleteByKey0": [P, P],
        "SubLayerAdd0": [P, P, P], "SubLayerDeleteByKey0": [P, P],
    }.items():
        declare(getattr(f, "Fwpm" + name), D, *arguments)
    engine = P()
    _filter_check(f.FwpmEngineOpen0(None, 10, None, None, c.byref(engine)), "opening the filter engine")
    try:
        _filter_check(f.FwpmTransactionBegin0(engine, 0), "starting a change")
        yield f, engine
        _filter_check(f.FwpmTransactionCommit0(engine), "saving the change")
    finally:
        f.FwpmEngineClose0(engine)  # an unfinished change is dropped


def _filter_check(status: int, what: str, *fine: int) -> None:  # pragma: no cover - Windows only
    if status & 0xFFFFFFFF not in (0, *fine):
        raise WindowsBoxError(status & 0xFFFFFFFF, f"{what} failed ({status & 0xFFFFFFFF:#x})")


def everyone_but(account_sid_text: str) -> str:
    """Who the filter lets through.  The refusal names the account itself,
    which a process cannot remove from its token: giving it up makes it
    "only for refusals", and this is one."""

    groups = ("WD", "AU", "BU", "RC", "AC", "S-1-15-2-2")
    return f"O:SYG:SYD:(D;;CC;;;{account_sid_text})" + "".join(f"(A;;CC;;;{item})" for item in groups)


def block_network(sid: str) -> None:  # pragma: no cover - Windows only
    unblock_network(sid)
    descriptor, size = api().descriptor(everyone_but(sid))
    blob = _Blob(size, descriptor.value)
    with _engine() as (f, engine):
        layer = _Sublayer()
        layer.key, layer.display, layer.flags, layer.weight = _Guid.of(uuid.uuid5(_SPACE, sid)), _Display("AiNIR box", _COMMENT), 1, 0xFFF0
        _filter_check(f.FwpmSubLayerAdd0(engine, c.byref(layer), None), "adding the filter")
        for name, where in _CONNECT.items():
            for action, weight in ((_PERMIT, 10), (_BLOCK, 1)):
                condition = _Condition()
                condition.field = (c.c_uint32 * 4).from_buffer_copy(uuid.UUID("af043a0a-b34d-4f86-979c-c90371af6e66").bytes_le)  # the user
                condition.value = _Value(14, c.cast(c.pointer(blob), c.c_void_p))
                item = _Filter()
                item.key = _Guid.of(uuid.uuid5(_SPACE, f"{sid} {name} {action}"))
                item.display = _Display("AiNIR box", "lets every other account through" if action == _PERMIT else "blocks the box account")
                item.flags = 1  # stays after a restart
                item.layer, item.sublayer, item.weight = _Guid.of(uuid.UUID(where)), layer.key, _Value(1, weight)
                if action == _PERMIT:
                    item.count, item.conditions = 1, c.cast(c.pointer(condition), c.c_void_p)
                item.action.type = action
                _filter_check(f.FwpmFilterAdd0(engine, c.byref(item), None, None), f"adding the filter for {name}")


def unblock_network(sid: str) -> None:  # pragma: no cover - Windows only
    gone = (0x80320003, 0x80320007)  # there was none
    with _engine() as (f, engine):
        for name in _CONNECT:
            for action in (_PERMIT, _BLOCK):
                _filter_check(f.FwpmFilterDeleteByKey0(engine, c.byref(_Guid.of(uuid.uuid5(_SPACE, f"{sid} {name} {action}")))), "removing the filter", *gone)
        _filter_check(f.FwpmSubLayerDeleteByKey0(engine, c.byref(_Guid.of(uuid.uuid5(_SPACE, sid)))), "removing the filter", *gone)


__all__ = [
    "Access", "Opened", "Process", "WindowsBoxError", "apply_request", "base_python", "close_again", "close_moved", "edit_entries", "everyone_but", "finish_request",
    "forget", "given_to", "handed_down", "identity", "inherit", "is_administrator", "load_state", "lock_file", "make_request", "names_for", "opened_path", "own_git", "remove", "run_as_administrator", "set_access", "split_entries", "start", "state_path",
]
