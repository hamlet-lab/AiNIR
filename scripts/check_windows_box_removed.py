"""CI only, Windows, as an administrator: `box-setup --remove` leaves no
account, group, filter, hidden drive, access entry or state behind."""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ainir.shell_gate import windows_box as box  # noqa: E402
from ainir.shell_gate.box import find_backend, toolchain_folders  # noqa: E402
from ainir.winacl import current_user_sid  # noqa: E402


# Windows lets every program write here, so setup closes it to the box.
SHARED = os.path.join(os.environ["ProgramData"], "Microsoft", "DeviceSync")


def filters() -> str:
    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder) / "filters.xml"
        subprocess.run(["netsh", "wfp", "show", "filters", f"file={target}"], check=True, capture_output=True)
        return target.read_text(encoding="utf-8", errors="replace")


def entries_left(sids: set[str]) -> int:
    """How many files in the home folder and the tools name the box, by
    Windows' own listing and not by what AiNIR wrote down."""

    found, home = 0, str(Path.home())
    with tempfile.TemporaryDirectory() as folder:
        for number, place in enumerate([home, os.path.dirname(box.base_python()), *toolchain_folders(os.environ, home, home)]):
            target = Path(folder) / f"{number}.txt"
            subprocess.run(["icacls", place, "/save", str(target), "/T", "/C", "/Q"], capture_output=True)
            for line in target.read_text(encoding="utf-16-le", errors="replace").splitlines():
                named = line.startswith("D:") and not sids.isdisjoint(re.findall(r"S-1-5-21-[0-9-]+", line))
                found += named
                if named and found < 6:
                    print("  names the box:", line[:300])
    return found


def look(sid: str, sids: set[str]) -> dict[str, object]:
    names = box.names_for(current_user_sid())
    root = os.environ["SystemDrive"] + "\\"
    listing = subprocess.run(["icacls", root], check=True, capture_output=True, text=True).stdout
    return {
        "accounts": any(box.account_sid(name) for name in names.values()),
        "filter": "AiNIR box" in filters(),
        "hidden drive": names["group"] in listing,
        "closed folder": bool(sid) and sid in box.api().security_text(SHARED, 4),
        "entries": entries_left(sids),
        "written down": box.opened_path().exists(),
        "state": find_backend()[0] is not None,
    }


def main() -> int:
    sid = box.account_sid(box.names_for(current_user_sid())["group"]) or ""
    given = box.Opened(box.opened_path()).read()
    sids = {sid, *(item for seed, path in given for item in box.given_to(seed, path))}
    print(len(given), "paths were opened")
    before = look(sid, sids)
    done = subprocess.run([sys.executable, "-m", "ainir", "shell", "box-setup", "--remove"])
    after = look(sid, sids)
    print("before:", before)
    print("after: ", after)
    return 0 if done.returncode == 0 and all(before.values()) and not any(after.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
