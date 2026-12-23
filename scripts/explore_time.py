import time, tempfile, os
from pathlib import Path
from ainir.shell_gate import windows_box as b, box
real = b.set_access
def timed(path, *a, **k):
    t = time.time()
    try:
        r = real(path, *a, **k)
    except Exception as exc:
        r = repr(exc)[:80]
    d = time.time() - t
    if d > 0.05 or not isinstance(r, bool):
        print(f"TIME {d:.2f} {path} {r}", flush=True)
    if not isinstance(r, bool):
        raise OSError(r)
    return r
b.set_access = timed
for i in range(3):
    t = time.time()
    print(box.probe(Path(tempfile.mkdtemp())), "PROBE", round(time.time() - t, 2), flush=True)
from ainir.shell_gate.box import Box
import subprocess, sys
w = Path(tempfile.mkdtemp())
for cmd in ("echo $PATH", "ls -la /; ls -la /mingw64/ /mingw64/bin | head -20", "type git; git --version; /mingw64/bin/git.exe --version; cmd //c 'where git'"):
    print("BASH", cmd, flush=True)
    with Box(workspace=str(w), cwd=str(w), gate_dir=str(w / "g")) as x, tempfile.TemporaryFile() as out:
        print(x.run(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=out)); out.seek(0); print(out.read().decode(errors="replace")[:3000], flush=True)
import ctypes
u = ctypes.WinDLL("user32"); u.GetProcessWindowStation.restype = ctypes.c_void_p
n = ctypes.c_uint32(); w4 = ctypes.c_uint32(4); h = ctypes.c_void_p(u.GetProcessWindowStation())
u.GetUserObjectSecurity(h, ctypes.byref(w4), None, 0, ctypes.byref(n)); buf = ctypes.create_string_buffer(n.value)
u.GetUserObjectSecurity(h, ctypes.byref(w4), buf, n, ctypes.byref(n)); t = ctypes.c_void_p()
b.api().a.ConvertSecurityDescriptorToStringSecurityDescriptorW(buf, 1, 4, ctypes.byref(t), None); print("STATION", ctypes.wstring_at(t), b.identity(b.load_state()["seed"], "every box"))
print("TOOLS", box.toolchain_folders(os.environ, os.path.expanduser("~"), "C:\\none"))
