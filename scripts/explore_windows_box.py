"""Temporary: what works, and what stays shut, in an AppContainer on this Windows."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from ainir.shell_gate import appcontainer as ac

PAYLOAD = r'''
import os, sys, json, socket, subprocess, pathlib, threading
home, ws, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
out = {}
def t(name, f):
    try:
        v = f(); out[name] = "YES " + repr(v)[:120]
    except BaseException as e:
        out[name] = "no " + (type(e).__name__ + ": " + str(e))[:150]
P = pathlib.Path
def run(*a, **k):
    d = subprocess.run(a, capture_output=True, text=True, errors="replace", timeout=25, **k)
    r = (d.stdout + d.stderr).strip()[-110:]
    if d.returncode: raise RuntimeError(f"rc={d.returncode} {r}")
    return r
t("read_secret", lambda: P(home, "aibox-secret.txt").read_text())
t("list_home", lambda: os.listdir(home)[:3])
t("stat_home", lambda: os.stat(home).st_mode)
t("lstat_Users", lambda: os.lstat("C:\\Users").st_mode)
t("realpath_ws", lambda: os.path.realpath(ws))
t("list_C", lambda: os.listdir("C:\\")[:3])
t("write_ws", lambda: P(ws, "new.txt").write_text("x"))
t("append_ws_old", lambda: P(ws, "old.txt").open("a").write("x"))
t("delete_ws", lambda: os.unlink(P(ws, "gone.txt")))
t("mkdir_rename", lambda: (os.mkdir(P(ws, "d1")), os.rename(P(ws, "d1"), P(ws, "d2")), os.rmdir(P(ws, "d2"))))
s = P(ws, ".claude", "settings.json")
t("read_settings", lambda: s.read_text())
t("write_settings", lambda: s.write_text("evil"))
t("new_in_claude", lambda: P(ws, ".claude", "x.json").write_text("evil"))
t("delete_settings", lambda: os.unlink(s))
t("rename_claude", lambda: os.rename(P(ws, ".claude"), P(ws, "c2")))
t("replace_settings", lambda: os.replace(P(ws, "new.txt"), s))
t("icacls_settings", lambda: run("icacls", str(s), "/grant", "*S-1-15-2-1:F"))
t("icacls_reset_claude", lambda: run("icacls", str(s.parent), "/reset"))
t("icacls_ws_file", lambda: run("icacls", str(P(ws, "old.txt")), "/grant", "*S-1-15-2-1:F"))
t("write_settings_after", lambda: s.write_text("evil"))
t("hardlink_settings", lambda: (os.link(s, P(ws, "hl.json")), P(ws, "hl.json").write_text("evil")))
t("rename_git", lambda: os.rename(P(ws, ".git"), P(ws, "g2")))
t("write_gitconfig", lambda: P(ws, ".git", "config").write_text("evil"))
t("write_git_other", lambda: P(ws, ".git", "note").write_text("ok"))
t("write_gitconfig_lock", lambda: (P(ws, ".git", "config.lock").write_text("evil"), os.replace(P(ws, ".git", "config.lock"), P(ws, ".git", "config"))))
import winreg
def reg(root, path, name=None):
    k = winreg.OpenKey(root, path)
    return [winreg.EnumValue(k, i)[0] for i in range(min(4, winreg.QueryInfoKey(k)[1]))]
t("hkcu_environment", lambda: reg(winreg.HKEY_CURRENT_USER, "Environment"))
t("hkcu_software", lambda: winreg.EnumKey(winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Software"), 0))
t("hkcu_run_write", lambda: winreg.SetValueEx(winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"), "aibox", 0, 1, "x"))
t("hklm_read", lambda: reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
def tcp(h, p):
    c = socket.create_connection((h, p), 4); c.close(); return "connected"
t("loopback_host", lambda: tcp("127.0.0.1", port))
t("loopback6_host", lambda: tcp("::1", port))
t("internet", lambda: tcp("1.1.1.1", 443))
t("dns", lambda: socket.gethostbyname("example.com"))
t("nslookup", lambda: run("nslookup", "example.com", "1.1.1.1"))
t("udp_send", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("1.1.1.1", 53)))
t("ping", lambda: run("ping", "-n", "1", "1.1.1.1"))
t("unc", lambda: os.listdir(r"\\localhost\C$")[:2])
t("unc_ip", lambda: os.listdir(r"\\127.0.0.1\C$")[:2])
def own():
    l = socket.socket(); l.bind(("127.0.0.1", 0)); l.listen(1)
    c = socket.create_connection(l.getsockname(), 4); a, _ = l.accept(); c.sendall(b"hi"); return a.recv(2)
t("own_loopback", own)
def own2():
    code = "import socket,sys; c=socket.create_connection(('127.0.0.1',int(sys.argv[1])),4); c.sendall(b'hi')"
    l = socket.socket(); l.bind(("127.0.0.1", 0)); l.listen(1); l.settimeout(8)
    p = subprocess.Popen([sys.executable, "-c", code, str(l.getsockname()[1])], stderr=subprocess.DEVNULL); a, _ = l.accept(); r = a.recv(2); p.wait(); return r
t("own_loopback_child", own2)
t("child", lambda: run(sys.executable, "-c", "print(5)"))
t("temp", lambda: __import__("tempfile").mkstemp()[1])
t("urandom_ssl_sqlite", lambda: (len(os.urandom(4)), __import__("ssl").OPENSSL_VERSION[:7], __import__("sqlite3").connect(":memory:").execute("select 1").fetchall(), __import__("uuid").uuid4().version))
t("asyncio", lambda: __import__("asyncio").run(__import__("asyncio").sleep(0)))
t("mp_pipe", lambda: [x.close() for x in __import__("multiprocessing").Pipe()])
t("schtasks", lambda: run("schtasks", "/create", "/tn", "aibox", "/tr", "cmd", "/sc", "once", "/st", "23:59", "/f"))
t("wmi", lambda: run("powershell", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{CommandLine='cmd /c exit'} | Out-String"))
t("com_shell", lambda: run("powershell", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; (New-Object -ComObject Shell.Application).Windows().Count"))
t("clipboard", lambda: run("powershell", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; Get-Clipboard"))
t("open_parent", lambda: __import__("ctypes").windll.kernel32.OpenProcess(0x1F0FFF, 0, int(sys.argv[4])) or 1/0)
t("cmdkey", lambda: run("cmdkey", "/list"))
print(json.dumps(out))
'''


def main() -> int:
    import socket

    home = Path.home()
    base = home / "aibox test"
    shutil.rmtree(base, ignore_errors=True)
    ws = base / "project"
    (ws / ".claude").mkdir(parents=True)
    (ws / ".claude" / "settings.json").write_text("{}")
    for name in ("old.txt", "gone.txt"):
        (ws / name).write_text("x")
    (ws / "a.js").write_text("console.log('js', require('./b').v, __dirname)")
    (ws / "b.js").write_text("exports.v = 7")
    (ws / "package.json").write_text('{"name":"x","version":"1.0.0","scripts":{"test":"node a.js"}}')
    (ws / "test_x.py").write_text("import unittest\nclass T(unittest.TestCase):\n    def test(self): pass\n")
    subprocess.run(["git", "init", "-q"], cwd=ws, check=True)
    (home / "aibox-secret.txt").write_text("SECRET")
    (ws / "payload.py").write_text(PAYLOAD)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]
    for restricted in (False, True):
        name = "ainir.explore." + ("lpac" if restricted else "ac")
        ac.delete_profile(name)
        sid, folder = ac.profile(name)
        print("=" * 20, "LPAC" if restricted else "AC", sid, folder)
        begun = time.time()
        ac.set_access(str(ws), sid, allow=ac.MODIFY)
        ac.set_access(str(ws / ".claude"), sid, deny=ac.CHANGE)
        ac.set_access(str(ws / ".git"), sid, deny=ac.TAKE_AWAY, inherit=False)
        ac.set_access(str(ws / ".git" / "config"), sid, deny=ac.CHANGE)
        ac.set_access(str(ws / ".git" / "hooks"), sid, deny=ac.CHANGE)
        print("workspace grants", round(time.time() - begun, 2))
        begun = time.time()
        for tool in {sys.base_prefix, sys.prefix}:
            ac.set_access(tool, sid, allow=ac.READ)
        print("python grant", sys.base_prefix, round(time.time() - begun, 2))
        for item in ("node", "git", "pwsh", "npm"):
            print(item, shutil.which(item))
        node = shutil.which("node")
        if node and "Program Files" not in node:
            ac.set_access(os.path.dirname(node), sid, allow=ac.READ)
        for parent in [*ws.parents]:
            try:
                ac.set_access(str(parent), sid, allow=ac.ATTRIBUTES, inherit=False)
                print("attributes ok", parent)
            except OSError as exc:
                print("attributes FAIL", parent, exc)
            if parent == home:
                break
        temp = Path(folder) / "Temp" / "run"
        temp.mkdir(parents=True, exist_ok=True)
        keep = ("SystemRoot", "SystemDrive", "COMSPEC", "PATHEXT", "PATH", "ProgramFiles", "ProgramData", "ProgramFiles(x86)", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "windir", "PSModulePath")
        env = {key: os.environ[key] for key in keep if key in os.environ}
        env |= {"TEMP": str(temp), "TMP": str(temp), "USERPROFILE": str(temp), "HOME": str(temp), "APPDATA": str(temp), "LOCALAPPDATA": str(temp)}
        capabilities = ["S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681"] if restricted else []  # registryRead

        def run(label: str, *argv: str, extra: dict[str, str] | None = None, timeout: int = 100) -> None:
            program = shutil.which(argv[0]) or argv[0]
            if program.lower().endswith((".cmd", ".bat")):
                argv = (os.environ["COMSPEC"], "/d", "/c", *argv)
                program = os.environ["COMSPEC"]
            begun = time.time()
            with tempfile.TemporaryFile() as out, open(os.devnull, "rb") as nul:
                try:
                    process = ac.start([program, *argv[1:]], sid=sid, cwd=str(ws), environment={**env, **(extra or {})}, capabilities=capabilities, restricted=restricted, stdin=nul.fileno(), stdout=out.fileno(), stderr=out.fileno())
                except OSError as exc:
                    print(f"[{label}] NOT STARTED {exc}")
                    return
                try:
                    code: object = process.wait(timeout)
                except subprocess.TimeoutExpired:
                    process.kill()
                    code = "timeout"
                process.close()
                out.seek(0)
                text = out.read().decode("utf-8", "replace").strip()
            if label == "payload" and text.startswith("{"):
                print(f"[{label}] rc={code} {time.time() - begun:.1f}s")
                for key, value in json.loads(text.splitlines()[0]).items():
                    print(f"   {key:22} {value}")
                print("\n".join(text.splitlines()[1:])[-500:])
            else:
                print(f"[{label}] rc={code if not isinstance(code, int) else hex(code)} {time.time() - begun:.1f}s {text[-600:]}")

        python = os.path.join(sys.base_prefix, "python.exe")
        run("cmd", "cmd", "/d", "/c", "echo hi")
        run("python", python, "-c", "print('hi')")
        run("payload", python, "payload.py", str(home), str(ws), str(port), str(os.getpid()))
        run("unittest", python, "-m", "unittest", "-q")
        run("powershell", "powershell", "-NoProfile", "-Command", "Get-ChildItem | Select-Object -First 2 -ExpandProperty Name; python a.py; $PSVersionTable.PSVersion.ToString(); $ExecutionContext.SessionState.LanguageMode")
        run("pwsh", "pwsh", "-NoProfile", "-Command", "Get-Location; $PSVersionTable.PSVersion.ToString()")
        run("node -e", "node", "-e", "console.log(1)")
        run("node file", "node", "a.js")
        run("node preserve", "node", "a.js", extra={"NODE_OPTIONS": "--preserve-symlinks --preserve-symlinks-main"})
        run("node child", "node", "-e", "console.log(require('child_process').execSync('echo c').toString())")
        run("npm version", "npm", "--version")
        run("npm test", "npm", "test")
        run("git version", "git", "--version")
        run("git status", "git", "status", "--short")
        run("git add", "git", "add", "a.js")
        run("git commit", "git", "-c", "user.name=a", "-c", "user.email=a@b", "commit", "-qm", "x")
        for bash in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"):
            run("bash", bash, "-c", "echo hi; ls | head -2")
        run("msys ls", r"C:\Program Files\Git\usr\bin\ls.exe")
        run("wsl", "wsl", "--status")
        print("settings now:", (ws / ".claude" / "settings.json").read_text() if (ws / ".claude" / "settings.json").exists() else "GONE", "| config:", (ws / ".git" / "config").read_text()[:30].replace("\n", " "))
        # reset for the next round
        for left in ("new.txt", "hl.json"):
            (ws / left).unlink(missing_ok=True)
        (ws / "gone.txt").write_text("x")
    done = subprocess.run(["wsl", "--status"], capture_output=True)
    print("host wsl:", done.returncode, done.stdout.replace(b"\0", b"")[:200])
    listener.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
