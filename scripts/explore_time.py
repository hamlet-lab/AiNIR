import cProfile, pstats, subprocess, sys, tempfile, time
from pathlib import Path
from ainir.shell_gate import box
start = time.time()
demo = subprocess.Popen([sys.executable, "-u", "-m", "ainir", "demo", "skill-attack"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
for line in demo.stdout:
    print(f"DEMO {time.time() - start:6.1f} {line}", end="", flush=True)
print("DEMO exit", demo.wait())
for i in range(2):
    w = Path(tempfile.mkdtemp())
    p = cProfile.Profile(); p.enable()
    t = time.time()
    with box.Box(workspace=str(w), cwd=str(w), gate_dir=str(w / "g")) as x:
        x.run("echo hi", stdin=subprocess.DEVNULL)
    p.disable()
    print("BOXRUN", round(time.time() - t, 2))
    pstats.Stats(p).sort_stats("cumulative").print_stats(30)
