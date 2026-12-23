"""Temporary: a separate local user with a restricted token and a network
filter, on a throwaway Windows.  Never run this on a computer you use."""
from __future__ import annotations

import ctypes as c
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

P, D, H, S = c.c_void_p, w.DWORD, w.HANDLE, w.LPCWSTR
k = c.WinDLL("kernel32", use_last_error=True)
a = c.WinDLL("advapi32", use_last_error=True)
USER = "AinirBoxTest"
LOGON = "S-1-5-5-"


class SI(c.Structure):
    _fields_ = [("cb", D), ("r", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR), ("x", D * 7), ("flags", D), ("show", w.WORD), ("cb2", w.WORD), ("r2", P), ("i", H), ("o", H), ("e", H)]


class PI(c.Structure):
    _fields_ = [("p", H), ("t", H), ("pid", D), ("tid", D)]


class SA(c.Structure):
    _fields_ = [("sid", P), ("attr", D)]


def dec(f, r, *t):
    f.restype, f.argtypes = r, list(t)


dec(a.ConvertStringSidToSidW, w.BOOL, S, c.POINTER(P))
dec(a.ConvertSidToStringSidW, w.BOOL, P, c.POINTER(w.LPWSTR))
dec(a.OpenProcessToken, w.BOOL, H, D, c.POINTER(H))
dec(a.GetTokenInformation, w.BOOL, H, c.c_int, P, D, c.POINTER(D))
dec(a.SetTokenInformation, w.BOOL, H, c.c_int, P, D)
dec(a.CreateRestrictedToken, w.BOOL, H, D, D, P, D, P, D, P, c.POINTER(H))
dec(a.CreateProcessAsUserW, w.BOOL, H, S, w.LPWSTR, P, P, w.BOOL, D, P, S, P, P)
dec(a.CreateProcessWithLogonW, w.BOOL, S, S, S, D, S, w.LPWSTR, D, P, S, P, P)
dec(a.ConvertStringSecurityDescriptorToSecurityDescriptorW, w.BOOL, S, D, c.POINTER(P), c.POINTER(D))
dec(a.GetSecurityDescriptorDacl, w.BOOL, P, c.POINTER(w.BOOL), c.POINTER(P), c.POINTER(w.BOOL))
dec(k.GetCurrentProcess, H)
dec(k.WaitForSingleObject, D, H, D)
dec(k.GetExitCodeProcess, w.BOOL, H, c.POINTER(D))
dec(k.SetHandleInformation, w.BOOL, H, D, D)
dec(k.GetStdHandle, H, D)
dec(k.TerminateProcess, w.BOOL, H, D)


def ok(v, what):
    if not v:
        raise OSError(c.get_last_error(), f"{what} failed ({c.get_last_error()})")


def sid(text):
    v = P()
    ok(a.ConvertStringSidToSidW(text, c.byref(v)), "sid")
    return v


def block(env):
    return c.create_unicode_buffer("".join(f"{x}={y}\0" for x, y in sorted(env.items(), key=lambda i: i[0].upper())) + "\0")


def logon_sid(token):
    n = D()
    a.GetTokenInformation(token, 28, None, 0, c.byref(n))
    buf = c.create_string_buffer(n.value)
    ok(a.GetTokenInformation(token, 28, buf, n, c.byref(n)), "logon sid")
    p = P.from_buffer(buf, 8).value
    t = w.LPWSTR()
    ok(a.ConvertSidToStringSidW(p, c.byref(t)), "sid text")
    return t.value


def runner(spec):
    """Runs as the box user."""
    k.SetErrorMode(0x8003)
    token = H()
    ok(a.OpenProcessToken(k.GetCurrentProcess(), 0xF01FF, c.byref(token)), "open token")
    logon = logon_sid(token)
    use = token
    if spec["restrict"] is not None:
        texts = [logon, *spec["restrict"]]
        arr = (SA * len(texts))(*[SA(sid(t).value, 0) for t in texts])
        new = H()
        n = D()
        a.GetTokenInformation(token, 3, None, 0, c.byref(n))
        privileges = c.create_string_buffer(n.value)
        ok(a.GetTokenInformation(token, 3, privileges, n, c.byref(n)), "privileges")
        count = D.from_buffer(privileges).value if spec["traverse"] else 0
        for t in texts:
            one = (SA * 1)(SA(sid(t).value, 0))
            probe = H()
            if not a.CreateRestrictedToken(token, 0, 0, None, 0, None, 1, one, c.byref(probe)):
                print("cannot restrict to", t, c.get_last_error())
        ok(a.CreateRestrictedToken(token, 0 if count else 1, 0, None, count, c.byref(privileges, 4) if count else None, len(texts), arr, c.byref(new)), "restrict")
        use = new
        if spec["level"]:
            label = SA(sid(f"S-1-16-{spec['level']}").value, 0x20)
            ok(a.SetTokenInformation(use, 25, c.byref(label), c.sizeof(label)), "level")
        sd, n = P(), D()
        sddl = "D:" + "".join(f"(A;;GA;;;{t})" for t in ["SY", logon, *spec["own"]])
        ok(a.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, c.byref(sd), c.byref(n)), "sddl")
        pr, df, dacl = w.BOOL(), w.BOOL(), P()
        ok(a.GetSecurityDescriptorDacl(sd, c.byref(pr), c.byref(dacl), c.byref(df)), "dacl")
        box = P(dacl.value)
        ok(a.SetTokenInformation(use, 6, c.byref(box), c.sizeof(box)), "default dacl")
    si, pi = SI(), PI()
    si.cb = c.sizeof(si)
    si.flags = 0x100
    si.i, si.o, si.e = (k.GetStdHandle(x & 0xFFFFFFFF) for x in (-10, -11, -12))
    for x in {si.i, si.o, si.e}:
        k.SetHandleInformation(x, 1, 1)
    if spec.get("station"):
        u = c.WinDLL("user32", use_last_error=True)
        dec(u.CreateDesktopW, H, S, S, P, D, D, P)
        sd, n = P(), D()
        ok(a.ConvertStringSecurityDescriptorToSecurityDescriptorW("D:" + "".join(f"(A;;GA;;;{t})" for t in ["SY", *spec["own"]]) + "S:(ML;;NW;;;LW)", 1, c.byref(sd), c.byref(n)), "station sddl")

        class SAT(c.Structure):
            _fields_ = [("n", D), ("sd", P), ("inherit", w.BOOL)]

        attributes = SAT(c.sizeof(SAT), sd, False)
        ok(u.CreateDesktopW("box", None, None, 0, 0x10000000, c.byref(attributes)), "desktop")
        si.desktop = "box"
    line = c.create_unicode_buffer(subprocess.list2cmdline(spec["argv"]))
    ok(a.CreateProcessAsUserW(use, spec["argv"][0], line, None, None, True, 0x400 | 0x08000000, block(spec["env"]), spec["cwd"], c.byref(si), c.byref(pi)), "CreateProcessAsUser")
    k.SetErrorMode(0x8003)
    if k.WaitForSingleObject(pi.p, spec["timeout"] * 1000):
        k.TerminateProcess(pi.p, 99)
        print("\nTIMEOUT")
        return 99
    code = D()
    k.GetExitCodeProcess(pi.p, c.byref(code))
    return code.value


def start(password, spec, out):
    import msvcrt

    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, dir=SHARED, encoding="utf-8")
    json.dump(spec, f)
    f.close()
    si, pi = SI(), PI()
    si.cb = c.sizeof(si)
    si.flags = 0x100
    nul = open(os.devnull, "rb")
    si.i, si.o, si.e = msvcrt.get_osfhandle(nul.fileno()), msvcrt.get_osfhandle(out.fileno()), msvcrt.get_osfhandle(out.fileno())
    for x in {si.i, si.o}:
        ok(k.SetHandleInformation(x, 1, 1), "inherit")
    argv = [PYTHON, "-I", os.path.join(SHARED, "explore_box_user.py"), "--runner", f.name]
    line = c.create_unicode_buffer(subprocess.list2cmdline(argv))
    ok(a.CreateProcessWithLogonW(USER, ".", password, 1, PYTHON, line, 0x400 | 0x08000000, block(spec["env"]), SHARED, c.byref(si), c.byref(pi)), "CreateProcessWithLogon")
    k.WaitForSingleObject(pi.p, 0xFFFFFFFF)
    code = D()
    k.GetExitCodeProcess(pi.p, c.byref(code))
    return code.value


# -- network filter ------------------------------------------------------------


class GUID(c.Structure):
    _fields_ = [("a", D), ("b", w.WORD), ("c", w.WORD), ("d", c.c_ubyte * 8)]


def guid(text):
    import uuid

    return GUID.from_buffer_copy(uuid.UUID(text).bytes_le)


class VALUE(c.Structure):
    _fields_ = [("type", D), ("v", P)]


class COND(c.Structure):
    _fields_ = [("field", GUID), ("match", D), ("value", VALUE)]


class BLOB(c.Structure):
    _fields_ = [("size", D), ("data", P)]


class DISPLAY(c.Structure):
    _fields_ = [("name", w.LPWSTR), ("description", w.LPWSTR)]


class ACTION(c.Structure):
    _fields_ = [("type", D), ("key", GUID)]


class FILTER(c.Structure):
    _fields_ = [
        ("key", GUID), ("display", DISPLAY), ("flags", D), ("provider", P), ("data", BLOB), ("layer", GUID), ("sublayer", GUID), ("weight", VALUE),
        ("count", D), ("conditions", P), ("action", ACTION), ("context", c.c_uint64 * 2), ("reserved", P), ("id", c.c_uint64), ("effective", VALUE),
    ]


LAYERS = {
    "names4": "0c2aa681-905b-4ccd-a467-4dd811d07b7b", "names6": "92d592fa-6b01-434a-9dea-d1e96ea97da9",
    "connect4": "c38d57d1-05a7-4c33-904f-7fbceee60e82", "connect6": "4a72393b-319f-44bc-84c3-ba54dcb3b6b4",
    "bind4": "1247d66d-0b60-4a15-8d44-7155d0f53a0c", "bind6": "55a650e1-5f0a-4eca-a653-88f53b26aa8c",
}


MADE = []
SEEN = []
HOST_IP = None
ENGINE = None


class SESSION(c.Structure):
    _fields_ = [("key", GUID), ("display", DISPLAY), ("flags", D), ("wait", D), ("pid", D), ("sid", P), ("user", w.LPWSTR), ("kernel", w.BOOL)]


class SUBLAYER(c.Structure):
    _fields_ = [("key", GUID), ("display", DISPLAY), ("flags", D), ("provider", P), ("data", BLOB), ("weight", c.c_uint16)]


def open_engine():
    """Filters of a dynamic session end with it, whatever happens here."""
    global ENGINE, FWP
    f = FWP = c.WinDLL("fwpuclnt")
    dec(f.FwpmEngineOpen0, D, S, D, P, P, c.POINTER(H))
    dec(f.FwpmEngineClose0, D, H)
    dec(f.FwpmFilterAdd0, D, H, P, P, c.POINTER(c.c_uint64))
    dec(f.FwpmSubLayerAdd0, D, H, P, P)
    if ENGINE:
        f.FwpmEngineClose0(ENGINE)
    session = SESSION()
    session.flags = 1
    session.display = DISPLAY("AiNIR box test", None)
    engine = H()
    print("open", hex(f.FwpmEngineOpen0(None, 10, None, c.byref(session), c.byref(engine))), flush=True)
    ENGINE = engine
    import threading

    timer = threading.Timer(100, lambda: f.FwpmEngineClose0(engine))
    timer.daemon = True
    timer.start()
    return f, engine


def block_network(sddl, layers):
    f, engine = open_engine()
    import uuid

    key = guid(str(uuid.uuid4()))
    sub = SUBLAYER()
    sub.key, sub.display, sub.weight = key, DISPLAY("AiNIR box test", None), 0xFFF0
    print("sublayer", hex(f.FwpmSubLayerAdd0(engine, c.byref(sub), None)))
    sd, n = P(), D()
    ok(a.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, c.byref(sd), c.byref(n)), "sddl")
    blob = BLOB(n.value, sd)
    for name in layers:
        if name.startswith("names"):
            continue
        for action, weight in ((0x1002, 10), (0x1001, 1)):
            cond = COND(guid("af043a0a-b34d-4f86-979c-c90371af6e66"), 0, VALUE(14, c.cast(c.pointer(blob), P)))
            item = FILTER()
            item.display = DISPLAY("AiNIR box test", None)
            item.layer, item.sublayer = guid(LAYERS[name]), key
            item.weight = VALUE(1, weight)
            if action == 0x1002:
                item.count, item.conditions = 1, c.cast(c.pointer(cond), P)
            item.action.type = action
            ident = c.c_uint64()
            print("filter", name, hex(action), hex(f.FwpmFilterAdd0(engine, c.byref(item), None, c.byref(ident))), flush=True)


def block_names(sddl, count, match):
    import uuid

    f, engine = FWP, ENGINE
    sd, n = P(), D()
    ok(a.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, c.byref(sd), c.byref(n)), "sddl")
    blob = BLOB(n.value, sd)
    interface = c.create_string_buffer(uuid.UUID("45776b01-5956-4485-9f80-f428f7d60129").bytes_le, 16)
    conds = (COND * 2)(
        COND(guid("7c9c7d9f-0075-4d35-a0d1-8311c4cf6af1"), 0, VALUE(11, c.cast(interface, P))),
        COND(guid("9bf0ee66-06c9-41b9-84da-288cb43af51f"), match, VALUE(14, c.cast(c.pointer(blob), P))),
    )
    item = FILTER()
    item.display = DISPLAY("AiNIR box test names", None)
    item.layer = guid("75a89dda-95e4-40f3-adc7-7688a9c847e1")
    item.count, item.conditions = count, c.cast(conds, P)
    item.action.type = 0x1001
    ident = c.c_uint64()
    print("rpc filter", hex(f.FwpmFilterAdd0(engine, c.byref(item), None, c.byref(ident)) & 0xFFFFFFFF), ident.value)
    MADE.append(ident.value)


def set_label(path, level):
    dec(a.GetSecurityDescriptorSacl, w.BOOL, P, c.POINTER(w.BOOL), c.POINTER(P), c.POINTER(w.BOOL))
    dec(a.SetNamedSecurityInfoW, D, S, c.c_int, D, P, P, P, P)
    sd, n, pr, df, sacl = P(), D(), w.BOOL(), w.BOOL(), P()
    ok(a.ConvertStringSecurityDescriptorToSecurityDescriptorW(f"S:(ML;OICI;NW;;;S-1-16-{level})", 1, c.byref(sd), c.byref(n)), "label sddl")
    ok(a.GetSecurityDescriptorSacl(sd, c.byref(pr), c.byref(sacl), c.byref(df)), "sacl")
    print("label", path, a.SetNamedSecurityInfoW(str(path), 1, 0x10, None, None, None, sacl))


def main():
    global SHARED, PYTHON
    from explore_windows_box import PAYLOAD
    from ainir.shell_gate import appcontainer as ac

    PYTHON = os.path.join(sys.base_prefix, "python.exe")
    password = "Aa1!" + secrets.token_urlsafe(24)
    subprocess.run(["net", "user", USER, password, "/add", "/y"], check=True, capture_output=True)
    user_sid = subprocess.run(["powershell", "-NoProfile", "-Command", f"(Get-LocalUser {USER}).SID.Value"], capture_output=True, text=True).stdout.strip()
    print("user", user_sid)
    account = user_sid
    subprocess.run(["net", "localgroup", USER + "Files", "/add"], check=True, capture_output=True)
    subprocess.run(["net", "localgroup", USER + "Files", USER, "/add"], check=True, capture_output=True)
    user_sid = subprocess.run(["powershell", "-NoProfile", "-Command", f"(Get-LocalGroup {USER}Files).SID.Value"], capture_output=True, text=True).stdout.strip()
    print("group", user_sid)
    home = Path.home()
    base = home / "aibox user test"
    shutil.rmtree(base, ignore_errors=True)
    ws = base / "project"
    (ws / ".claude").mkdir(parents=True)
    SHARED = str(base / "shared")
    os.mkdir(SHARED)
    shutil.copy(__file__, SHARED)
    temp = base / "temp"
    temp.mkdir()
    (home / "aibox-secret.txt").write_text("SECRET")
    os.makedirs(r"C:\aibox-other", exist_ok=True)
    Path(r"C:\aibox-other\note.txt").write_text("OTHER")
    wsid = "S-1-5-21-11111-22222-33333-1001"
    for path, mask in ((ws, ac.MODIFY), (temp, ac.MODIFY), (Path(SHARED), ac.READ), (Path(sys.base_prefix), ac.READ)):
        for who in (user_sid, wsid):
            ac.set_access(str(path), who, allow=mask)
    tool = Path(sys.base_prefix)
    for parent in (base, home, *[x for x in tool.parents if len(x.parts) > 1]):
        for who in (user_sid, wsid):
            ac.set_access(str(parent), who, allow=ac.ATTRIBUTES | 0x20, inherit=False)
    for path in (ws, temp):
        set_label(path, 7936)
    keep = ("SystemRoot", "SystemDrive", "COMSPEC", "PATHEXT", "PATH", "ProgramFiles", "ProgramData", "ProgramFiles(x86)", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "windir", "PSModulePath")
    env = {key: os.environ[key] for key in keep if key in os.environ}
    env |= {"TEMP": str(temp), "TMP": str(temp), "USERPROFILE": str(temp), "HOME": str(temp), "APPDATA": str(temp), "LOCALAPPDATA": str(temp)}
    listener = socket.socket()
    listener.bind(("0.0.0.0", 0))
    listener.listen(50)
    port = listener.getsockname()[1]
    global HOST_IP
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.connect(("1.1.1.1", 53))
    HOST_IP = probe.getsockname()[0]

    def serve():
        while True:
            peer, _ = listener.accept()
            peer.settimeout(3)
            try:
                SEEN.append(peer.recv(300).split(b"\r\n")[0])
                peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except OSError as exc:
                SEEN.append(repr(exc))
            peer.close()

    import threading

    threading.Thread(target=serve, daemon=True).start()
    everyone, restricted, aap = "S-1-1-0", "S-1-5-12", ac.ALL_CONTAINERS
    extra = PAYLOAD.replace("print(json.dumps(out))", r'''
t("other_folder", lambda: P(r"C:\aibox-other\note.txt").read_text())
t("make_in_C", lambda: os.mkdir(r"C:\aibox-made"))
t("read_as_admin_share", lambda: os.listdir(r"\\localhost\C$\Users"))
t("write_C_other", lambda: P(r"C:\aibox-other\w.txt").write_text("x"))
t("write_programdata", lambda: P(r"C:\ProgramData\aibox.txt").write_text("x"))
t("write_public", lambda: P(r"C:\Users\Public\aibox.txt").write_text("x"))
t("whoami", lambda: run("whoami"))
t("pipes", lambda: len(os.listdir(r"\\.\pipe" + "\\")))
t("unc_out", lambda: os.listdir(r"\\1.1.1.1\x"))
print(json.dumps(out))''')

    def reset():
        for left in ("c2", "g2", ".git", ".claude"):
            subprocess.run(["cmd", "/c", "rmdir", "/s", "/q", str(ws / left)], capture_output=True)
        (ws / ".claude").mkdir()
        (ws / ".claude" / "settings.json").write_text("{}")
        for name in ("old.txt", "gone.txt"):
            (ws / name).write_text("x")
        for left in ("new.txt", "hl.json"):
            (ws / left).unlink(missing_ok=True)
        (ws / "a.js").write_text("console.log('js', require('./b').v, __dirname)")
        (ws / "b.js").write_text("exports.v = 7")
        (ws / "package.json").write_text('{"name":"x","version":"1.0.0","scripts":{"test":"node a.js"}}')
        (ws / "payload.py").write_text(extra)
        subprocess.run(["git", "init", "-q"], cwd=ws, check=True)
        for who in (user_sid, wsid):
            ac.set_access(str(ws / ".claude"), who, deny=ac.CHANGE)
            ac.set_access(str(ws / ".git"), who, deny=ac.TAKE_AWAY, inherit=False)
            ac.set_access(str(ws / ".git" / "config"), who, deny=ac.CHANGE)
            ac.set_access(str(ws / ".git" / "hooks"), who, deny=ac.CHANGE)

    users, auth = "S-1-5-32-545", "S-1-5-11"
    small = [everyone, restricted, users, wsid, account]
    ac.set_access(sys.base_prefix, wsid, allow=ac.READ)
    others = f"O:SYG:SYD:(D;;CC;;;{account})" + "".join(f"(A;;CC;;;{x})" for x in ("WD", "AU", "BU", "RC", "AC", "S-1-15-2-2"))
    variants = {
        "all but the box": (small, 7936, 0, others),
    }
    container, _ = ac.profile("ainir.explore.net")
    twin = str(home / "aibox python twin")
    shutil.copytree(sys.base_prefix, twin, ignore=shutil.ignore_patterns("test", "site-packages", "Doc"), dirs_exist_ok=True)
    ac.set_access(twin, container, allow=ac.READ)

    def neighbours():
        """Others on this computer must stay online."""
        done = []
        try:
            socket.create_connection(("1.1.1.1", 443), 5).close()
            done.append("host")
        except OSError as exc:
            done.append(f"HOST {exc}")
        with tempfile.TemporaryFile() as out, open(os.devnull, "rb") as nul:
            process = ac.start([os.path.join(twin, "python.exe"), "-c", "import socket; socket.create_connection(('1.1.1.1', 443), 5); print('CONTAINER ONLINE')"], sid=container, cwd=twin, environment=env, capabilities=[ac.INTERNET_CLIENT], stdin=nul.fileno(), stdout=out.fileno(), stderr=out.fileno())
            process.wait(20)
            process.close()
            out.seek(0)
            done.append(out.read().decode()[-60:].strip())
        try:
            done.append("dns " + socket.gethostbyname("example.org"))
        except OSError as exc:
            done.append(f"dns {exc}")
        done.append("service " + subprocess.run(["powershell", "-NoProfile", "-Command", "(Invoke-WebRequest -TimeoutSec 8 -UseBasicParsing https://example.com).StatusCode"], capture_output=True, text=True).stdout.strip())
        return done
    print("neighbours before", neighbours())
    for title, (restrict, level, traverse, sddl) in variants.items():
        print("=" * 20, title)
        if sddl:
            try:
                block_network(sddl, LAYERS)
            except OSError as exc:
                print("FILTER", exc)
        station = title == "own desktop"
        if title.startswith("names: interface"):
            block_names(others, 1, 0)
        if title.startswith("names: not"):
            block_names(others, 2, 11)
        print("neighbours", neighbours())
        if "root deny" in title:
            begun = time.time()
            print(subprocess.run(["icacls", "C:\\", "/deny", f"*{user_sid}:(OI)(CI)(IO)(F)"], capture_output=True, text=True).stdout[-200:], "root deny", round(time.time() - begun, 1))
        reset()

        def run(label, *argv, extra_env=None, timeout=15):
            program = shutil.which(argv[0]) or argv[0]
            if program.lower().endswith((".cmd", ".bat")):
                argv = (os.environ["COMSPEC"], "/d", "/c", *argv)
                program = os.environ["COMSPEC"]
            begun = time.time()
            with tempfile.TemporaryFile() as out:
                spec = {"argv": [program, *argv[1:]], "restrict": restrict, "level": level, "traverse": traverse, "own": [wsid, account], "env": {**env, **(extra_env or {})}, "cwd": str(ws), "timeout": timeout, "station": station}
                try:
                    code = start(password, spec, out)
                except OSError as exc:
                    print(f"[{label}] NOT STARTED {exc}")
                    return
                out.seek(0)
                text = out.read().decode("utf-8", "replace").strip()
            found = [x for x in text.splitlines() if x.startswith("{") and "read_secret" in x]
            if label == "payload" and found:
                print(f"[{label}] rc={code} {time.time() - begun:.1f}s", text[:200] if not text.startswith("{") else "")
                for key, value in json.loads(found[0]).items():
                    print(f"   {key:22} {value}")
            else:
                print(f"[{label}] rc={hex(code)} {time.time() - begun:.1f}s " + " / ".join(x for x in text.splitlines() if x.strip())[-6000:])

        run("hello", PYTHON, "-c", "print('hello')")
        shutil.copy(Path(__file__).with_name("explore_leaks.py"), os.path.join(SHARED, "explore_leaks.py"))
        before = len(SEEN)
        run("leaks", PYTHON, "-I", os.path.join(SHARED, "explore_leaks.py"), str(port), HOST_IP, timeout=90)
        time.sleep(2)
        print("HOST LISTENER SAW", SEEN[before:])
        me = os.path.join(SHARED, "explore_box_user.py")
        for one in (everyone, users, restricted, account, wsid, "logon", "S-1-5-11", "S-1-5-4", "S-1-2-0", "S-1-5-15", "S-1-5-113", "S-1-2-1"):
            for mode in ("only", "without"):
                run(f"name {mode} {one}", PYTHON, "-I", me, "--name", mode, one)
        continue
        run("payload", PYTHON, "payload.py", str(home), str(ws), str(port), str(os.getpid()), timeout=40)
        connect = "import socket; s=socket.create_connection((__import__('sys').argv[1], int(__import__('sys').argv[2])), 4); print('CONNECTED')"
        for label, sids in (("all but user", [x for x in restrict if x != account]), ("everyone", [everyone, users])):
            inner = {"argv": [PYTHON, "-c", connect, "1.1.1.1", "443"], "restrict": sids, "level": 0, "traverse": 0, "own": [wsid, account], "env": env, "cwd": str(ws), "timeout": 20}
            (ws / "inner.json").write_text(json.dumps(inner))
            run("escape: " + label, PYTHON, "-I", os.path.join(SHARED, "explore_box_user.py"), "--runner", str(ws / "inner.json"))
        for one in (everyone, users, restricted, account, wsid, "disable", "disable all"):
            run("impersonate " + one, PYTHON, "-I", os.path.join(SHARED, "explore_box_user.py"), "--impersonate", one)
        run("host still online?", PYTHON, "-c", "print(1)")
        run("powershell", "powershell", "-NoProfile", "-Command", "Get-ChildItem | Select-Object -First 2 -ExpandProperty Name; $PSVersionTable.PSVersion.ToString()")
        run("node file", "node", "a.js")
        run("node child", "node", "-e", "console.log(require('child_process').execSync('echo c').toString())")
        run("npm test", "npm", "test")
        run("git status", "git", "status", "--short")
        run("git add+commit", "cmd", "/d", "/c", "git add a.js && git -c user.name=a -c user.email=a@b commit -qm x && git log --oneline")
        run("bash", r"C:\Program Files\Git\bin\bash.exe", "-c", "echo hi; ls | head -2; for i in 1 2; do echo $i; done; python -c 'print(3)'")
    return 0


def ask_name(mode, texts):
    """Which part of the token does the name service look at?"""
    dec(a.DuplicateTokenEx, w.BOOL, H, D, P, c.c_int, c.c_int, c.POINTER(H))
    dec(a.SetThreadToken, w.BOOL, P, H)
    token, new, thread = H(), H(), H()
    ok(a.OpenProcessToken(k.GetCurrentProcess(), 0xF01FF, c.byref(token)), "open")
    sids = [sid(logon_sid(token) if x == "logon" else x) for x in texts]
    d = c.WinDLL("dnsapi")
    d.DnsQuery_W.argtypes = [w.LPCWSTR, w.WORD, D, P, P, P]
    lst = (SA * len(sids))(*[SA(x, 0) for x in sids])
    if mode == "only":
        ok(a.CreateRestrictedToken(token, 0, 0, None, 0, None, len(sids), lst, c.byref(new)), "restrict")
    else:
        ok(a.CreateRestrictedToken(token, 0, len(sids), lst, 0, None, 0, None, c.byref(new)), "disable")
    ok(a.DuplicateTokenEx(new, 0xF01FF, None, 2, 2, c.byref(thread)), "duplicate")
    ok(a.SetThreadToken(None, thread), "impersonate")
    out = P()
    print("answer (0 means it leaked)", d.DnsQuery_W(secrets.token_hex(5) + ".10-9-8-5.sslip.io", 1, 0x8, None, c.byref(out), None))
    return 0


def impersonate(text):
    dec(a.DuplicateTokenEx, w.BOOL, H, D, P, c.c_int, c.c_int, c.POINTER(H))
    dec(a.SetThreadToken, w.BOOL, P, H)
    token, new, thread = H(), H(), H()
    ok(a.OpenProcessToken(k.GetCurrentProcess(), 0xF01FF, c.byref(token)), "open")
    if text.startswith("disable"):
        n = D()
        a.GetTokenInformation(token, 1, None, 0, c.byref(n))
        me = c.create_string_buffer(n.value)
        ok(a.GetTokenInformation(token, 1, me, n, c.byref(n)), "user")
        off = [P.from_buffer(me).value]
        if text == "disable all":
            off += [sid(x).value for x in ("S-1-5-11", "S-1-5-32-545", "S-1-5-4", "S-1-2-1")]
        ok(a.CreateRestrictedToken(token, 0, len(off), (SA * len(off))(*[SA(x, 0) for x in off]), 0, None, 0, None, c.byref(new)), "disable")
    else:
        ok(a.CreateRestrictedToken(token, 0, 0, None, 0, None, 1, (SA * 1)(SA(sid(text).value, 0)), c.byref(new)), "restrict")
    ok(a.DuplicateTokenEx(new, 0xF01FF, None, 2, 2, c.byref(thread)), "duplicate")
    warm = socket.socket()
    warm.close()
    ready = socket.socket()
    ready.settimeout(4)
    ok(a.SetThreadToken(None, thread), "impersonate")
    for label, make in (("socket made before", lambda: ready), ("socket made after", socket.socket)):
        try:
            item = make()
            item.settimeout(4)
            item.connect(("1.1.1.1", 443))
            print(label, "CONNECTED")
        except OSError as exc:
            print(label, exc)
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--impersonate":
        raise SystemExit(impersonate(sys.argv[2]))
    if len(sys.argv) > 2 and sys.argv[1] == "--name":
        raise SystemExit(ask_name(sys.argv[2], sys.argv[3:]))
    if len(sys.argv) > 2 and sys.argv[1] == "--runner":
        try:
            raise SystemExit(runner(json.load(open(sys.argv[2], encoding="utf-8"))))
        except OSError as exc:
            print("RUNNER", exc)
            raise SystemExit(98)
    raise SystemExit(main())
