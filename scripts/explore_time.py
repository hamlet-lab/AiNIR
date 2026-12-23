import os, subprocess, sys, tempfile, time
from pathlib import Path
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from ainir.shell_gate import box, windows_box
home = tempfile.mkdtemp()
base = {k: os.environ[k] for k in ("SystemRoot", "COMSPEC", "PATHEXT", "TEMP", "TMP", "LOCALAPPDATA", "ProgramFiles", "ProgramData", "SystemDrive", "PATH")}
base.update(HOME=home, USERPROFILE=home)
upper = {k.upper(): v for k, v in os.environ.items()}
print("PSMODULEPATH", upper.get("PSMODULEPATH"))
variants = {
    "as is": {}, "real home": {"USERPROFILE": os.environ["USERPROFILE"]}, "module path": {"PSModulePath": upper.get("PSMODULEPATH", "")},
    "system modules": {"PSModulePath": os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "Modules")},
    "appdata": {"APPDATA": os.environ["APPDATA"]}, "windir": {"windir": os.environ["SystemRoot"]}, "x86": {"ProgramFiles(x86)": upper["PROGRAMFILES(X86)"]},
}
for name, extra in variants.items():
    t = time.time()
    d = subprocess.run(["powershell", "-NoProfile", "-Command", "mkdir x" + str(abs(hash(name)))], cwd=home, env={**base, **extra}, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    print("PS", name, round(time.time() - t, 1), d.returncode, d.stderr[:200], flush=True)
probe = r'''
import ctypes, os, sys, winreg
b = ctypes.create_unicode_buffer(300)
for n in (0x28, 0x1c, 0x1a, 0x23, 0x24):
    ctypes.windll.shell32.SHGetFolderPathW(None, n, None, 0, b); print("FOLDER", n, b.value)
ctypes.windll.shell32.SHGetFolderPathW(None, 0x28, None, 0, b); home = b.value
ok = []
seen = 0
for top in (home, r"C:\ProgramData", r"C:\Windows\Temp", r"C:\Windows\Tasks", r"C:\Windows\System32\Tasks", r"C:\Windows\System32\spool", r"C:\Users\Public", r"C:\Windows\tracing"):
    for d, _, _ in os.walk(top):
        seen += 1
        p = os.path.join(d, "ainir-left")
        try:
            open(p, "a").close(); ok.append(d)
        except OSError:
            pass
print("LEFT", seen, ok)
for k in ("", "Software", r"Software\AppDataLow", r"Software\Classes", "Environment", "Console", r"Software\Microsoft\Command Processor"):
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, k + r"\ainirleft", 0, winreg.KEY_WRITE) as h: winreg.SetValueEx(h, "x", 0, 1, "y"); print("KEY", k, "written")
    except OSError as e: print("KEY", k, e)
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, k, 0, winreg.KEY_SET_VALUE) as h: winreg.SetValueEx(h, "ainirx", 0, 1, "y"); print("VALUE", k, "written")
    except OSError as e: print("VALUE", k, e)
'''
for i in range(2):
    w = Path(tempfile.mkdtemp()); (w / "p.py").write_text(probe)
    t = time.time()
    with box.Box(workspace=str(w), cwd=str(w), gate_dir=str(w / "g")) as x, tempfile.TemporaryFile() as out:
        x.run_program([windows_box.base_python(), str(w / "p.py")], stdin=subprocess.DEVNULL, stdout=out, stderr=out)
        out.seek(0); print("BOXRUN", round(time.time() - t, 2)); print(out.read().decode(errors="replace")[:6000], flush=True)
