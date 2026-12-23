"""Temporary: which part of the box's token does Windows' name service look at?"""
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from ainir.shell_gate import windows_box, windows_runner
from ainir.shell_gate.box import Box

source = Path(windows_runner.__file__).read_text(encoding="utf-8")
full = "names = [logon, EVERYONE, USERS, RESTRICTED, account, *identities]"
assert full in source
base = Path.home() / "names-test"
(base / "w").mkdir(parents=True, exist_ok=True)
code = """
import socket, sys
print('started', end=' ')
try:
    print('LEAK', socket.gethostbyname(sys.argv[1]))
except OSError as exc:
    print('no', exc)
"""
for title, line in {
    "all": full,
    "no logon": full.replace("logon, ", ""),
    "no everyone": full.replace("EVERYONE, ", ""),
    "no users": full.replace("USERS, ", ""),
    "no restricted": full.replace("RESTRICTED, ", ""),
    "no account": full.replace("account, ", ""),
    "no everyone, no users": full.replace("EVERYONE, USERS, ", ""),
    "plus network sid": full.replace("account, ", "account, 'S-1-5-2', "),
}.items():
    changed = base / "runner.py"
    changed.write_text(source.replace(full, line), encoding="utf-8")
    windows_runner.__file__ = str(changed)
    with tempfile.TemporaryFile() as out:
        try:
            with Box(workspace=str(base / "w"), cwd=str(base / "w"), gate_dir=str(base / "gate")) as box:
                rc = box.run_program([windows_box.base_python(), "-c", code, secrets.token_hex(5) + ".10-9-8-7.sslip.io"], stdin=subprocess.DEVNULL, stdout=out, stderr=out, timeout=60)
        except Exception as exc:
            rc = repr(exc)
        out.seek(0)
        print(f"NAMES [{title}] {rc} {out.read().decode(errors='replace').strip()[-200:]}", flush=True)
try:
    done = subprocess.run(["powershell", "-NoProfile", "-Command", "sc.exe sdshow dnscache; sc.exe qsidtype dnscache; Get-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters | Out-String"], capture_output=True, text=True)
    print(done.stdout)
except OSError:
    pass
