"""CI only, Windows, as an administrator: is the box as good for a person who
is not one?

Makes a throwaway standard account, lets *it* ask for the box, applies the
request as the administrator, and runs the box tests as that account.
"""
from __future__ import annotations

import ctypes as c
import os
from pathlib import Path
import secrets
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ainir.shell_gate import windows_box as box  # noqa: E402
from ainir.shell_gate.windows_runner import ProcessInformation, StartupInfo, check  # noqa: E402

PERSON = "AinirCiPerson"
ROOT = Path(__file__).resolve().parents[1]


def run_as(password: str, argv: list[str], log: Path) -> tuple[int, str]:
    """The person's own profile and environment; output through a file."""

    it = box.api()
    startup, started = StartupInfo(), ProcessInformation()
    startup.cb, startup.flags = c.sizeof(startup), 0x100
    with log.open("w+b") as out, box._handles(subprocess.DEVNULL, out, out) as (startup.stdin, startup.stdout, startup.stderr):
        line = c.create_unicode_buffer(subprocess.list2cmdline(argv))
        check(it.a.CreateProcessWithLogonW(PERSON, ".", password, 1, argv[0], line, 0x400 | 0x08000000, None, str(ROOT), c.byref(startup), c.byref(started)), "starting as the person")
        it.k.WaitForSingleObject(started.process, 0xFFFFFFFF)
        code = c.c_uint32()
        it.k.GetExitCodeProcess(started.process, c.byref(code))
    return code.value, log.read_text(encoding="utf-8", errors="replace")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    password = "Aa1!" + secrets.token_urlsafe(16)
    subprocess.run(["net", "user", PERSON, password, "/add", "/y"], check=True, capture_output=True)
    logs = Path(os.environ.get("RUNNER_TEMP") or ROOT)
    python = box.base_python()
    code, text = run_as(password, [python, "-m", "ainir", "shell", "box-setup", "--request"], logs / "person-request.txt")
    print(text)
    if code:
        return 1
    request = text.split('--apply "', 1)[1].split('"', 1)[0]
    subprocess.run([python, "-m", "ainir", "shell", "box-setup", "--apply", request], check=True)
    code, text = run_as(password, [python, "-m", "ainir", "shell", "box-setup", "--finish", request], logs / "person-finish.txt")
    print(text)
    if code:
        return 1
    tests = ["tests/test_shell_gate_windows_box.py", "tests/test_shell_gate_box.py"]
    runner = "import os, sys; os.environ['AINIR_REQUIRE_BOX'] = '1'; import pytest; sys.exit(pytest.main(sys.argv[1:]))"
    code, text = run_as(password, [python, "-c", runner, "-q", "-p", "no:cacheprovider", "-rs", *tests], logs / "person-tests.txt")
    print(text)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
