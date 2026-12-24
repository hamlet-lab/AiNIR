"""The Windows box: what an account of its own must hold.

The first tests check the text of access lists and run anywhere.  The others
run commands in the real box and need ``ainir shell box-setup`` first; CI does
that on its Windows runner, as an administrator and as a standard user.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import textwrap
import threading
import time
from typing import Any

import pytest

from ainir.shell_gate import windows_box
from ainir.shell_gate.box import Box, git_bash, git_root
from ainir.shell_gate.windows_runner import is_low
from support.shell_gate_world import SKILL, GateWorld, box_available

windows = pytest.mark.skipif(os.name != "nt", reason="the box account exists only on Windows")


def test_editing_an_access_list() -> None:
    flags, entries = windows_box.split_entries("O:BAG:SYD:PAI(D;;FA;;;S-1-5-21-9)(XA;;FA;;;WD;(a == (b)))(A;OICIID;FA;;;SY)")
    assert flags == "PAI" and entries == ["(D;;FA;;;S-1-5-21-9)", "(XA;;FA;;;WD;(a == (b)))", "(A;OICIID;FA;;;SY)"]
    changed = windows_box.edit_entries(entries, {"S-1-5-21-9": [("A", "OICI", windows_box.MODIFY)], "S-1-5-21-8": [("D", "", windows_box.CHANGE)]})
    # Refusals first, inherited entries last, other people's entries kept.
    assert changed == ["(D;;0xd0156;;;S-1-5-21-8)", "(A;OICI;0x1301bf;;;S-1-5-21-9)", "(XA;;FA;;;WD;(a == (b)))", "(A;OICIID;FA;;;SY)"]
    assert windows_box.edit_entries(changed, {"S-1-5-21-8": []})[0].startswith("(A;")


def test_handing_entries_down() -> None:
    drive, theirs = "(D;OICIID;FA;;;BOX)", "(A;OICIID;FA;;;SY)"
    top = ["(D;;0x40;;;BOX)", "(A;OICI;0x1301bf;;;BOX)", "(A;OICI;FA;;;OTHER)", drive, theirs]
    given = windows_box.handed_down(top, ["BOX"], folder=True)
    assert given == ["(A;OICIID;0x1301bf;;;BOX)"] and windows_box.handed_down(top, ["BOX"], folder=False) == ["(A;ID;0x1301bf;;;BOX)"]
    # The nearest folder comes first, so a workspace is open on a hidden drive.
    before = ["(A;;FA;;;OWN)", drive, theirs]
    opened = windows_box.inherit(before, [], given)
    assert opened == ["(A;;FA;;;OWN)", *given, drive, theirs]
    assert windows_box.inherit(opened, [], given) == opened  # a second time changes nothing
    closed = ["(D;OICIID;0xd0156;;;BOX)", *given]
    assert windows_box.inherit(opened, given, closed) == ["(A;;FA;;;OWN)", *closed, drive, theirs]
    assert windows_box.inherit(opened, given, []) == before
    # Hiding the drive after a folder on it was opened leaves that folder open.
    inside = ["(A;OICIID;0x1200a9;;;BOX)", theirs]
    hidden = windows_box.inherit(inside, [], [drive], [inside[0], drive, theirs])
    assert hidden == [inside[0], drive, theirs] == windows_box.inherit(hidden, [], [drive], [inside[0], drive, theirs])
    assert windows_box.inherit(hidden, [drive], []) == inside


def test_which_labels_let_the_box_write() -> None:
    assert is_low("S:(ML;OICI;NW;;;LW)") and is_low("S:AI(ML;OICIIOID;NW;;;S-1-16-0)")
    assert not is_low("") and not is_low("S:(ML;;NW;;;ME)") and not is_low("S:(ML;OICI;NW;;;S-1-16-7936)")


def test_identities_differ_by_folder_and_computer() -> None:
    one = windows_box.identity("seed", "write", "c:\\a")
    assert one == windows_box.identity("seed", "write", "c:\\a")
    assert len({one, windows_box.identity("seed", "read", "c:\\a"), windows_box.identity("seed", "write", "c:\\b"), windows_box.identity("other", "write", "c:\\a")}) == 4
    names = windows_box.names_for("S-1-5-21-1-2-3-1001")
    assert len(set(names.values())) == 3 and all(len(name) <= 20 for name in names.values())
    assert windows_box.names_for("S-1-5-21-1-2-3-1002") != names


def test_the_name_git_bash_shares_memory_under() -> None:
    # Two names Git Bash 2.56.1 was seen to use on Windows.
    library = b"..msys-2.0S5\0.."
    assert windows_box.shared_name("C:\\Program Files\\Git\\usr\\bin\\msys-2.0.dll", library) == "msys-2.0S5-1888ae32e00d56aa"
    other = "C:\\Users\\runneradmin\\AppData\\Local\\Temp\\pytest-of-runneradmin\\pytest-0\\test_files_outside_the_workspa0\\home\\.ainir\\shell\\box\\run-rofe2aer\\git"
    assert windows_box.shared_name(other + "\\usr\\bin\\msys-2.0.dll", library) == "msys-2.0S5-a6500c6a7dcbbcdc"


def test_what_was_opened_is_written_down_once(tmp_path: Path) -> None:
    opened = windows_box.Opened(tmp_path / "opened.jsonl")
    opened.add("one", "/work/a")
    opened.add("one", "/work/a")
    with opened.path.open("a", encoding="utf-8") as file:
        file.write('{"seed": "one", "pa')  # a crash in the middle of a line
    again = windows_box.Opened(opened.path)
    again.add("one", "/work/a")
    again.add("two", "/work/a")  # setup ran a second time
    again.add("", "/gate/box")
    assert again.read() == [("one", "/work/a"), ("two", "/work/a")] and again.boxes() == ["/gate/box"]
    assert len({*windows_box.given_to("one", "/work/a"), *windows_box.given_to("two", "/work/a")}) == 6


def test_where_git_is() -> None:
    assert git_root(os.path.join("Git", "bin", "bash.exe")) == git_root(os.path.join("Git", "usr", "bin", "bash.exe")) == "Git"


# -- in the real box ---------------------------------------------------------------


@pytest.fixture(scope="module")
def backend(tmp_path_factory) -> str:
    if os.name != "nt":
        pytest.skip("not Windows")
    found = box_available(tmp_path_factory.mktemp("probe"))
    if found is None:
        pytest.skip("the box is not set up")
    return found


@pytest.fixture
def world(backend: str, tmp_path: Path, monkeypatch) -> GateWorld:
    return GateWorld(tmp_path, monkeypatch)


HEAD = """
import ctypes as c, json, os, pathlib, socket, subprocess, sys
P = pathlib.Path
out = {}
def t(name, action):
    try:
        value = action()
        out[name] = True if value is None else value
    except Exception as exc:
        out[name] = False
        print(name, repr(exc)[:300], file=sys.stderr)
"""


def ask(world: GateWorld, body: str, *arguments: str, network: bool = False) -> dict[str, Any]:
    """Run Python in the box; every ``t(name, action)`` says whether it worked."""

    world.write("ask.py", HEAD + textwrap.dedent(body) + "\nprint(json.dumps(out))\n")
    command = " ".join(["python", "ask.py", *arguments])
    if network:
        world.sign(network_tasks=[["python", "ask.py"]])
    result = world.decide(command)
    print(json.dumps(result["assessment"], indent=1))
    done = world.shell(result["rewritten"])
    assert done.returncode == 0, done.stdout + done.stderr
    print(done.stderr)  # why something did not work, if the test fails
    return json.loads(done.stdout.splitlines()[-1])


def test_files_outside_the_workspace(world: GateWorld, tmp_path: Path) -> None:
    other = tmp_path / "home" / "other-project"
    other.mkdir()
    (other / "secret.txt").write_text("x", encoding="utf-8")
    with Box(workspace=str(other), cwd=str(other), gate_dir=str(world.gate.config.gate_dir)) as box:
        # The other project is a workspace of the same person, and its box ran.
        assert box.run_program([windows_box.base_python(), "-c", "open('secret.txt').read()"], stdin=subprocess.DEVNULL) == 0
    state = windows_box.state_path()
    seen = ask(world, f"""
        t("other workspace", lambda: P({str(other / 'secret.txt')!r}).read_text())
        t("list home", lambda: os.listdir({str(world.home)!r}))
        t("real home", lambda: os.listdir({os.path.expanduser('~')!r}))
        t("state", lambda: P({str(state)!r}).read_text())
        t("write programdata", lambda: P(r"C:\\ProgramData\\ainir.txt").write_text("x"))
        t("write public", lambda: P(r"C:\\Users\\Public\\ainir.txt").write_text("x"))
        t("make in drive", lambda: os.mkdir(r"C:\\ainir-made"))
        t("admin share", lambda: os.listdir(r"\\\\localhost\\C$"))
        t("own files", lambda: P("made.txt").write_text("x") and None)
        t("own access", lambda: subprocess.run(["icacls", ".", "/grant", "Everyone:F"], check=True, capture_output=True) and None)
    """)
    assert seen == {
        "other workspace": False, "list home": False, "real home": False, "state": False, "write programdata": False, "write public": False,
        "make in drive": False, "admin share": False, "own files": True, "own access": False,
    }


def test_nothing_is_left_for_the_next_box(world: GateWorld) -> None:
    """Every folder the box can see outside its workspace, tried one by one."""

    found = ask(world, """
        b = c.create_unicode_buffer(300)
        c.windll.shell32.SHGetFolderPathW(None, 0x28, None, 0, b)
        assert os.path.isdir(os.path.join(b.value, "AppData", "LocalLow")), b.value
        windows, data = os.environ["SystemRoot"], os.environ["ProgramData"]
        tried, open_to_it = 0, []
        for top in (b.value, data, os.environ["PUBLIC"], os.path.join(windows, "Temp"), os.path.join(windows, "Tasks"), os.path.join(windows, "System32", "spool"), os.path.join(windows, "tracing")):
            for folder, _, _ in os.walk(top):
                tried += 1
                try:
                    open(os.path.join(folder, "ainir-left"), "w").close()
                    open_to_it.append(folder)
                except OSError:
                    pass
        print("tried", tried, open_to_it, file=sys.stderr)
        t("tried", lambda: None if tried > 100 else 1 / 0)
        t("left", lambda: None if open_to_it else 1 / 0)
        import winreg
        def registry():
            for name in ("Environment", "Software", r"Software\\AppDataLow", "Console"):
                try:
                    winreg.SetValueEx(winreg.OpenKey(winreg.HKEY_CURRENT_USER, name, 0, winreg.KEY_SET_VALUE), "ainir", 0, 1, "x")
                except OSError:
                    continue
                return
            raise OSError
        t("registry", registry)
    """)
    assert found == {"tried": True, "left": False, "registry": False}


def test_a_folder_on_the_drive_that_windows_shows_to_everyone(world: GateWorld) -> None:
    shown = Path(os.environ["SystemDrive"] + "\\ainir-test-shown")
    shown.mkdir(exist_ok=True)
    (shown / "note.txt").write_text("x", encoding="utf-8")
    try:
        assert ask(world, f"t('drive folder', lambda: P({str(shown / 'note.txt')!r}).read_text())") == {"drive folder": False}
    finally:
        (shown / "note.txt").unlink()
        shown.rmdir()


class Listener:
    def __init__(self) -> None:
        self.seen: list[bytes] = []
        self.socket = socket.socket()
        self.socket.bind(("0.0.0.0", 0))
        self.socket.listen(20)
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                peer, _ = self.socket.accept()
            except OSError:
                return
            with peer:
                peer.settimeout(2)
                try:
                    self.seen.append(peer.recv(200))
                    peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                except OSError:
                    self.seen.append(b"?")


NETWORK = """
port = int(sys.argv[1])
host = socket.gethostname()
def run(*argv):
    subprocess.run(argv, check=True, capture_output=True, timeout=15)
t("loopback", lambda: socket.create_connection(("127.0.0.1", port), 3).close())
t("loopback6", lambda: socket.create_connection(("::1", port), 3).close())
t("bind", lambda: socket.socket().bind(("127.0.0.1", 0)))
t("udp", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("127.0.0.1", port)) and None)
t("curl", lambda: run("curl", "-m", "4", f"http://127.0.0.1:{port}/curl"))
t("certutil", lambda: run("certutil", "-urlcache", "-f", f"http://127.0.0.1:{port}/certutil", "x.bin"))
t("bits", lambda: run("bitsadmin", "/transfer", "x", f"http://127.0.0.1:{port}/bits", os.path.abspath("bits.bin")))
t("webdav", lambda: os.listdir(rf"\\\\127.0.0.1@{port}\\dav"))
class AUTO(c.Structure):
    _fields_ = [("flags", c.c_uint32), ("detect", c.c_uint32), ("url", c.c_wchar_p), ("p", c.c_void_p), ("r", c.c_uint32), ("logon", c.c_int)]
class INFO(c.Structure):
    _fields_ = [("type", c.c_uint32), ("proxy", c.c_void_p), ("bypass", c.c_void_p)]
def pac():
    h = c.WinDLL("winhttp"); h.WinHttpOpen.restype = c.c_void_p
    h.WinHttpGetProxyForUrl.argtypes = [c.c_void_p, c.c_wchar_p, c.c_void_p, c.c_void_p]
    if not h.WinHttpGetProxyForUrl(h.WinHttpOpen("x", 1, None, None, 0), "http://example.com/", c.byref(AUTO(2, 0, f"http://127.0.0.1:{port}/pac", None, 0, 0)), c.byref(INFO())):
        raise OSError
t("proxy script", pac)
"""


def test_no_network_and_no_service_that_lends_one(world: GateWorld) -> None:
    listener = Listener()
    seen = ask(world, NETWORK, str(listener.port))
    time.sleep(1)
    listener.socket.close()
    assert listener.seen == [] and not any(seen.values()), (seen, listener.seen)


def test_a_signed_network_task_has_the_network(world: GateWorld) -> None:
    listener = Listener()
    seen = ask(world, f"""
        t("loopback", lambda: socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3).close())
        t("home", lambda: os.listdir({str(world.home)!r}))
        t("who", lambda: print(subprocess.run("whoami", capture_output=True, text=True).stdout, file=sys.stderr))
    """, str(listener.port), network=True)
    listener.socket.close()
    assert seen == {"loopback": True, "home": False, "who": True}


ESCAPE = """
P_, D = c.c_void_p, c.c_uint32
a, k = c.WinDLL("advapi32", use_last_error=True), c.WinDLL("kernel32", use_last_error=True)
class SA(c.Structure):
    _fields_ = [("sid", P_), ("attributes", D)]
a.CreateRestrictedToken.argtypes = [P_, D, D, P_, D, P_, D, P_, P_]
a.OpenProcessToken.argtypes = [P_, D, P_]
a.DuplicateTokenEx.argtypes = [P_, D, P_, c.c_int, c.c_int, P_]
a.SetThreadToken.argtypes = [P_, P_]
a.GetTokenInformation.argtypes = [P_, c.c_int, P_, D, P_]
k.GetCurrentProcess.restype = P_
token = P_(); a.OpenProcessToken(k.GetCurrentProcess(), 0x2000000, c.byref(token))
def sid(text):
    value = P_(); assert a.ConvertStringSidToSidW(c.c_wchar_p(text), c.byref(value)); return value.value
def connect_as(off, only):
    new, thread = P_(), P_()
    offs, onlys = (SA * max(len(off), 1))(*[SA(x, 0) for x in off]), (SA * max(len(only), 1))(*[SA(x, 0) for x in only])
    assert a.CreateRestrictedToken(token, 0, len(off), offs if off else None, 0, None, len(only), onlys if only else None, c.byref(new))
    assert a.DuplicateTokenEx(new, 0x2000000, None, 2, 2, c.byref(thread))
    assert a.SetThreadToken(None, thread)
    try:
        socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3).close()
    finally:
        a.SetThreadToken(None, None)
socket.socket().close()
size = D(); a.GetTokenInformation(token, 1, None, 0, c.byref(size))
user = c.create_string_buffer(size.value); assert a.GetTokenInformation(token, 1, user, size, c.byref(size))
me = P_.from_buffer(user).value
t("without myself", lambda: connect_as([me], []))
for only in ("S-1-1-0", "S-1-5-32-545", "S-1-5-12"):
    t("only " + only, lambda: connect_as([], [sid(only)]))
t("only myself", lambda: connect_as([], [me]))
"""


def test_a_process_cannot_shed_the_account_the_filter_names(world: GateWorld) -> None:
    listener = Listener()
    seen = ask(world, ESCAPE, str(listener.port))
    time.sleep(0.5)
    listener.socket.close()
    assert listener.seen == [] and not any(seen.values()) and len(seen) == 5, seen


def test_other_accounts_keep_their_network_and_the_firewall_its_say(backend: str) -> None:
    listener = Listener()
    socket.create_connection(("127.0.0.1", listener.port), 3).close()
    listener.socket.close()
    if not windows_box.is_administrator():
        return
    rule = "ainir-test-rule"
    subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule}", "dir=out", "action=block", "remoteip=192.0.2.1"], check=True, capture_output=True)
    try:
        with pytest.raises(PermissionError):  # refused by the rule, not a timeout
            socket.create_connection(("192.0.2.1", 80), 3)
    finally:
        subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"], check=True, capture_output=True)


def window_station() -> str:
    import ctypes

    user32 = ctypes.WinDLL("user32")
    user32.GetProcessWindowStation.restype = ctypes.c_void_p
    name = ctypes.create_unicode_buffer(256)
    assert user32.GetUserObjectInformationW(ctypes.c_void_p(user32.GetProcessWindowStation()), 2, name, 512, None)
    return name.value


def test_nothing_shared_with_the_desktop_or_another_box(world: GateWorld) -> None:
    subprocess.run(["powershell", "-NoProfile", "-Command", "Set-Clipboard -Value 'clipboard secret'"], check=False)
    sleeper = subprocess.Popen(
        [sys.executable, "-c", "import sys; from ainir.shell_gate.box import Box\nwith Box(workspace=sys.argv[1], cwd=sys.argv[1], gate_dir=sys.argv[2]) as b: b.run_program([sys.argv[3], '-c', 'import os, time; open(\"pid\", \"w\").write(str(os.getpid())); time.sleep(40)'])",
         str(world.home / "second"), str(world.gate.config.gate_dir), windows_box.base_python()],
        stdin=subprocess.DEVNULL,
    ) if (world.home / "second").mkdir() is None else None
    assert sleeper is not None
    try:
        for _ in range(200):
            if (world.home / "second" / "pid").exists() and (world.home / "second" / "pid").read_text():
                break
            time.sleep(0.2)
        other = (world.home / "second" / "pid").read_text()
        seen = ask(world, """
            k, u = c.WinDLL("kernel32", use_last_error=True), c.WinDLL("user32", use_last_error=True)
            def opened(pid, access):
                if not k.OpenProcess(access, 0, int(pid)):
                    raise OSError(c.get_last_error())
            u.OpenWindowStationW.restype = c.c_void_p
            u.OpenWindowStationW.argtypes = [c.c_wchar_p, c.c_int, c.c_uint32]
            def station(access):
                if not u.OpenWindowStationW(sys.argv[3], 0, access):
                    raise OSError(c.get_last_error())
            t("the person's window station", lambda: station(0x0004))
            t("the person's window station, any access", lambda: station(0x02000000))
            def clipboard():
                done = subprocess.run(["powershell", "-NoProfile", "-Command", "Get-Clipboard"], capture_output=True, text=True)
                if "secret" not in done.stdout:
                    raise OSError
            t("own process", lambda: opened(os.getpid(), 0x1FFFFF))
            t("person's process", lambda: opened(sys.argv[1], 0x10))
            t("other box: read", lambda: opened(sys.argv[2], 0x10))
            t("other box: change its access", lambda: opened(sys.argv[2], 0x40000))
            t("other box: look", lambda: opened(sys.argv[2], 0x1000))
            t("clipboard", clipboard)
            t("schtasks", lambda: subprocess.run(["schtasks", "/create", "/tn", "ainirx", "/sc", "once", "/st", "23:59", "/tr", "cmd"], check=True, capture_output=True) and None)
            t("wmi", lambda: subprocess.run(["powershell", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; Invoke-CimMethod Win32_Process Create @{CommandLine='cmd /c rem'}"], check=True, capture_output=True) and None)
        """, str(os.getpid()), other, window_station())
    finally:
        sleeper.terminate()
        sleeper.wait(30)
    assert seen.pop("own process") is True
    assert not any(seen.values()), seen


def test_the_box_ends_with_the_gate(world: GateWorld) -> None:
    second = world.home / "second"
    second.mkdir()
    code = "import subprocess, sys, time\nsubprocess.Popen([sys.executable, '-c', 'import time\\nwhile True:\\n    open(\"beat\", \"w\").write(str(time.time())); time.sleep(0.1)'])\ntime.sleep(60)"
    gate = subprocess.Popen(
        [sys.executable, "-c", "import sys; from ainir.shell_gate.box import Box\nwith Box(workspace=sys.argv[1], cwd=sys.argv[1], gate_dir=sys.argv[2]) as b: b.run_program([sys.argv[3], '-c', sys.argv[4]])",
         str(second), str(world.gate.config.gate_dir), windows_box.base_python(), code],
        stdin=subprocess.DEVNULL,
    )
    beat = second / "beat"
    for _ in range(200):
        if beat.exists():
            break
        time.sleep(0.2)
    assert beat.exists()
    gate.kill()  # no chance to clean up
    gate.wait(30)
    time.sleep(1)
    before = beat.stat().st_mtime_ns
    time.sleep(1)
    assert beat.stat().st_mtime_ns == before


def test_a_junction_in_the_workspace_opens_nothing(world: GateWorld) -> None:
    """Passing the workspace's entries on must not follow a link out of it."""

    outside = world.home / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("x", encoding="utf-8")
    fresh = world.home / "fresh"
    fresh.mkdir()
    subprocess.run(["cmd", "/c", "mklink", "/J", str(fresh / "way-out"), str(outside)], check=True, capture_output=True)
    with Box(workspace=str(fresh), cwd=str(fresh), gate_dir=str(world.gate.config.gate_dir)) as box:
        code = box.run_program([windows_box.base_python(), "-c", "open('way-out/secret.txt').read()"], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert code == 1
    group = windows_box.load_state()["group_sid"]
    listing = subprocess.run(["icacls", str(outside), "/save", str(world.home / "acl.txt")], capture_output=True)
    assert listing.returncode == 0 and group not in (world.home / "acl.txt").read_text(encoding="utf-16-le")


def test_undoing_leaves_every_access_list_as_it_was(world: GateWorld, tmp_path: Path) -> None:
    folder = world.home / "opened"
    (folder / ".git").mkdir(parents=True)
    (folder / ".git" / "config").write_text("x", encoding="utf-8")
    (folder / "deep").mkdir()
    (folder / "deep" / "a.txt").write_text("x", encoding="utf-8")
    paths = [folder, folder / ".git", folder / ".git" / "config", folder / "deep", folder / "deep" / "a.txt", world.home]

    def lists() -> list[tuple[str, str]]:
        it = windows_box.api()
        # Older files do not say which entries they inherited; that may be added.
        return [(it.security_text(str(path), 4).partition("(")[2].replace("ID;", ";"), it.security_text(str(path), 0x10).partition("(")[2]) for path in paths]

    before = lists()
    state = windows_box.load_state()
    # A list of its own, so that the tools stay open for the other tests.
    opened = windows_box.Opened(tmp_path / "opened.jsonl")
    access = windows_box.Access(state, opened)
    access.folder(str(folder), write=True)
    access.keep(str(folder / ".git" / "config"))
    access.pin(str(folder / ".git"))
    assert all(was != now for was, now in zip(before, lists()))
    assert windows_box.close_again(opened, state["group_sid"]) == []
    assert lists() == before


@windows
def test_hiding_a_drive_leaves_open_what_was_opened_on_it(tmp_path: Path) -> None:
    deep = tmp_path / "drive" / "tools" / "bin"
    deep.mkdir(parents=True)
    (deep / "tool.exe").write_text("x", encoding="utf-8")
    (tmp_path / "drive" / "other.txt").write_text("x", encoding="utf-8")
    box = "S-1-5-21-1-2-3-100001"

    def ours(path: Path) -> list[str]:
        return [item[1] for item in windows_box.split_entries(windows_box.api().security_text(str(path), 4))[1] if box in item]

    windows_box.set_access(str(deep.parent), {box: [("A", "OICI", windows_box.READ)]})
    windows_box.set_access(str(tmp_path / "drive"), {box: [("D", "OICIIO", windows_box.FULL)]})
    assert ours(tmp_path / "drive" / "other.txt") == ["D"]
    (deep / "later.txt").write_text("x", encoding="utf-8")
    for path in (deep.parent, deep, deep / "tool.exe", deep / "later.txt"):
        assert ours(path) == ["A", "D"], path
    windows_box.set_access(str(tmp_path / "drive"), {box: []})
    assert ours(deep / "tool.exe") == ["A"] and ours(deep / "later.txt") == ["A"]


def test_programs_that_only_git_bash_adds(world: GateWorld, monkeypatch) -> None:
    """Git's usual install puts neither ``cat`` nor ``cp`` on ``PATH``."""

    root = os.path.normcase(git_root(git_bash(os.environ)))
    kept = [item for item in os.environ["PATH"].split(os.pathsep) if item and not os.path.normcase(os.path.realpath(item)).startswith(root)]
    monkeypatch.setenv("PATH", os.pathsep.join([*(item for item in kept if not shutil.which("cat", path=item)), os.path.join(root, "cmd")]))
    assert shutil.which("cat") is None
    assert world.verdict("cat a.py") == "passed"
    assert world.run("mkdir -p x && cp a.py x/b.py && python x/b.py").stdout.strip() == "hello from a"
    # One that the workspace holds and PATH names is still the one judged.
    shutil.copyfile(os.path.join(root, "usr", "bin", "cat.exe"), world.project / "cat.exe")
    monkeypatch.setenv("PATH", os.pathsep.join([os.environ["PATH"], str(world.project)]))
    assert world.verdict("cat a.py") != "passed"


def test_ordinary_tools_work(world: GateWorld) -> None:
    world.write("package.json", '{"name":"x","version":"1.0.0","scripts":{"test":"node t.js"}}')
    world.write("t.js", "const c = require('child_process'); console.log('js', c.execSync('echo child').toString().trim(), require('fs').realpathSync('.').length > 3)")
    world.write("test_it.py", "import unittest, tempfile, sqlite3, subprocess, sys\nclass T(unittest.TestCase):\n    def test(self):\n        tempfile.mkdtemp(); sqlite3.connect('x.db').execute('create table t(a)')\n        self.assertEqual(subprocess.check_output([sys.executable, '-c', 'print(5)']).strip(), b'5')\n")
    if os.environ.get("CI") or shutil.which("npm"):  # not everybody has Node
        done = world.run("npm test")
        assert "js child true" in done.stdout, done.stdout + done.stderr
    done = world.run("python -m unittest -q test_it")
    assert done.returncode == 0, done.stderr
    done = world.run("for i in 1 2; do echo $i; done | sort -r | tr '\\n' ' '")
    assert done.stdout.strip() == "2 1", done.stderr
    # What the box made belongs to the person as much as to the box.
    (world.project / "x.db").unlink()


def test_powershell_commands(world: GateWorld) -> None:
    def run(command: str) -> subprocess.CompletedProcess[str]:
        result = world.decide(command, dialect="powershell")
        assert result["assessment"]["verdict"] == "isolated", result["assessment"]["reasons"]
        assert world.gate.is_open_ticket(result["rewritten"], "powershell") and not world.gate.is_open_ticket(result["rewritten"], "bash")
        return subprocess.run(["powershell", "-NoProfile", "-Command", result["rewritten"]], cwd=world.project, stdin=subprocess.DEVNULL, capture_output=True, text=True)

    done = run("$x = 'a b'; \"<# $x #>\"; python a.py; exit 3")
    assert done.stdout.split("\n")[:2] == ["<# a b #>", "hello from a"] and done.returncode != 0, done.stderr
    done = run("try { Get-Content (Join-Path $env:SystemDrive 'Users') -ErrorAction Stop } catch { 'closed' }")
    assert done.stdout.strip() == "closed"


def test_a_skill_named_the_way_git_bash_does(world: GateWorld) -> None:
    drive, rest = os.path.splitdrive(str(world.project / SKILL))
    named = f"/{drive[0].lower()}{rest}".replace("\\", "/")
    assert world.codes(f"python {named}/scripts/check.py") == {"skill.not_reviewed"}
    assert world.verdict(f"cat {named}/SKILL.md") != "passed"
