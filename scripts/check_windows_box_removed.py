"""CI only, Windows, as an administrator: `box-setup --remove` leaves no
account, group, filter, hidden drive or state behind."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ainir.shell_gate import windows_box as box  # noqa: E402
from ainir.shell_gate.box import find_backend  # noqa: E402
from ainir.winacl import current_user_sid  # noqa: E402


# Windows lets every program write here, so setup closes it to the box.
SHARED = os.path.join(os.environ["ProgramData"], "Microsoft", "DeviceSync")


def filters() -> str:
    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder) / "filters.xml"
        subprocess.run(["netsh", "wfp", "show", "filters", f"file={target}"], check=True, capture_output=True)
        return target.read_text(encoding="utf-8", errors="replace")


def look(sid: str) -> dict[str, bool]:
    names = box.names_for(current_user_sid())
    root = os.environ["SystemDrive"] + "\\"
    listing = subprocess.run(["icacls", root], check=True, capture_output=True, text=True).stdout
    return {
        "accounts": any(box.account_sid(name) for name in names.values()),
        "filter": "AiNIR box" in filters(),
        "hidden drive": names["group"] in listing,
        "closed folder": bool(sid) and sid in box.api().security_text(SHARED, 4),
        "state": find_backend()[0] is not None,
    }


def main() -> int:
    sid = box.account_sid(box.names_for(current_user_sid())["group"]) or ""
    before = look(sid)
    done = subprocess.run([sys.executable, "-m", "ainir", "shell", "box-setup", "--remove"])
    after = look(sid)
    print("before:", before)
    print("after: ", after)
    return 0 if done.returncode == 0 and all(before.values()) and not any(after.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
