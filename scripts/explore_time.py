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
print("TOOLS", box.toolchain_folders(os.environ, os.path.expanduser("~"), "C:\\none"))
