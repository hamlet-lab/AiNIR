"""The proxy refuses keys, configurations and stores that someone else can change.

On POSIX that is owner and mode bits; on Windows it is the owner and the
access list, read through the Win32 API.  The pure ACL rules are tested on
every platform; the real Windows checks run on the Windows CI runner.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

import pytest

from ainir.mcp_call_receipts import verify_mcp_call_receipt_log
from ainir.mcp_proxy_config import private_path_problems
from ainir.winacl import ADMINISTRATORS_SID, SYSTEM_SID, acl_problems, make_private

ME = "S-1-5-21-1-2-3-1001"
EVERYONE = "S-1-1-0"
USERS = "S-1-5-32-545"
ALLOW, DENY = 0x0, 0x1
FULL = 0x001F01FF
READ_ONLY = 0x00120089
INHERIT_ONLY = 0x08

windows_only = pytest.mark.skipif(os.name != "nt", reason="real Windows access lists")
posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits")


def _problems(owner: str, entries: list[tuple[int, int, int, str]] | None, *, secret: bool = False) -> list[str]:
    return acl_problems(owner, entries, user_sid=ME, secret=secret)


# -- the rules, on any platform -------------------------------------------------


def test_a_private_acl_has_no_problems() -> None:
    entries = [(ALLOW, 0, FULL, ME), (ALLOW, 0, FULL, SYSTEM_SID), (ALLOW, 0, FULL, ADMINISTRATORS_SID)]
    assert _problems(ME, entries, secret=True) == []


def test_another_owner_is_a_problem() -> None:
    assert any("belongs to another account" in p for p in _problems("S-1-5-21-9-9-9-1002", [(ALLOW, 0, FULL, ME)]))


def test_a_null_dacl_lets_everyone_change_it() -> None:
    assert any("no access list" in p for p in _problems(ME, None))


@pytest.mark.parametrize("mask", [0x2, 0x4, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000, FULL])
def test_anyone_else_who_can_write_is_a_problem(mask: int) -> None:
    problems = _problems(ME, [(ALLOW, 0, FULL, ME), (ALLOW, 0, mask, USERS)])
    assert problems and USERS in problems[0] and "can be changed" in problems[0]


def test_reading_matters_only_for_secrets() -> None:
    entries = [(ALLOW, 0, FULL, ME), (ALLOW, 0, READ_ONLY, EVERYONE)]
    assert _problems(ME, entries, secret=False) == []
    assert any("can be read by" in p and EVERYONE in p for p in _problems(ME, entries, secret=True))


def test_deny_and_inherit_only_entries_grant_nothing_here() -> None:
    entries = [(ALLOW, 0, FULL, ME), (DENY, 0, FULL, EVERYONE), (ALLOW, INHERIT_ONLY, FULL, EVERYONE)]
    assert _problems(ME, entries, secret=True) == []


def test_owner_rights_count_as_the_owner() -> None:
    owner_rights = "S-1-3-4"
    assert _problems(ME, [(ALLOW, 0, FULL, owner_rights)]) == []
    foreign = _problems("S-1-5-21-9-9-9-1002", [(ALLOW, 0, FULL, owner_rights)])
    assert any("the owner S-1-5-21-9-9-9-1002" in p for p in foreign)


# -- POSIX ---------------------------------------------------------------------------


@posix_only
def test_posix_a_secret_the_group_can_read_is_refused(tmp_path: Path) -> None:
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    secret = private / "token"
    secret.write_text("x" * 40, encoding="utf-8")
    secret.chmod(0o640)
    assert any("can be read by other users or the group" in p for p in private_path_problems(secret, label="token", secret=True))
    secret.chmod(0o600)
    assert private_path_problems(secret, label="token", secret=True) == []


@posix_only
def test_posix_a_writable_parent_directory_is_refused(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    config = shared / "proxy.json"
    config.write_text("{}", encoding="utf-8")
    config.chmod(0o600)
    assert any(str(shared) in p and "can be written" in p for p in private_path_problems(config, label="config"))


# -- Windows -------------------------------------------------------------------------


def _icacls(path: Path, *args: str) -> None:
    subprocess.run(["icacls", str(path), *args], check=True, capture_output=True, text=True)


@windows_only
def test_windows_make_private_leaves_nothing_to_report(tmp_path: Path) -> None:
    from ainir.winacl import path_problems

    folder = tmp_path / "private"
    folder.mkdir()
    make_private(folder)
    secret = folder / "key.pem"
    secret.write_text("secret", encoding="utf-8")
    make_private(secret)
    assert path_problems(folder) == []
    assert path_problems(secret, secret=True) == []
    assert private_path_problems(secret, label="key", secret=True) == []


@windows_only
def test_windows_a_file_everyone_can_write_is_refused(tmp_path: Path) -> None:
    folder = tmp_path / "private"
    folder.mkdir()
    make_private(folder)
    config = folder / "proxy.json"
    config.write_text("{}", encoding="utf-8")
    make_private(config)
    _icacls(config, "/grant", f"*{EVERYONE}:(W)")
    problems = private_path_problems(config, label="config")
    assert any(EVERYONE in p and "can be changed" in p for p in problems), problems


@windows_only
def test_windows_a_secret_users_can_read_is_refused(tmp_path: Path) -> None:
    folder = tmp_path / "private"
    folder.mkdir()
    make_private(folder)
    secret = folder / "token"
    secret.write_text("x" * 40, encoding="utf-8")
    make_private(secret)
    _icacls(secret, "/grant", f"*{USERS}:(R)")
    assert private_path_problems(secret, label="token") == []
    problems = private_path_problems(secret, label="token", secret=True)
    assert any(USERS in p and "can be read" in p for p in problems), problems


@windows_only
def test_windows_a_folder_others_can_add_files_to_is_refused(tmp_path: Path) -> None:
    folder = tmp_path / "approvals"
    folder.mkdir()
    make_private(folder)
    _icacls(folder, "/grant", f"*{USERS}:(OI)(CI)(M)")
    problems = private_path_problems(folder, label="approvals")
    assert any(USERS in p for p in problems), problems


# -- several processes share one receipt log ----------------------------------------------

_WRITER = """
import sys
from pathlib import Path
from ainir.mcp_call_receipts import MCPCallReceiptLog
from ainir.signing import load_or_create_signing_key
key, _ = load_or_create_signing_key(Path(sys.argv[1]) / "key.pem")
log = MCPCallReceiptLog(Path(sys.argv[1]) / "receipts", key)
for n in range(int(sys.argv[2])):
    log.append(decision="invalid", forwarded=False, reason="writer " + sys.argv[3], failed_checks=[], error=None,
               transport={}, proxy_binding={}, profile={}, request={"n": n}, envelope=None, host_context=None, assessment=None)
"""


def test_processes_writing_one_receipt_log_keep_one_chain(tmp_path: Path) -> None:
    """Each proxy process (stdio and HTTP side by side) appends under a file lock."""

    from ainir.signing import load_or_create_signing_key

    load_or_create_signing_key(tmp_path / "key.pem")
    script = tmp_path / "writer.py"
    script.write_text(_WRITER, encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(Path(__file__).resolve().parents[1] / "src"), os.environ.get("PYTHONPATH", "")]))
    writers = [subprocess.Popen([sys.executable, str(script), str(tmp_path), "15", str(n)], env=env) for n in range(4)]
    assert all(proc.wait(timeout=120) == 0 for proc in writers)
    lines = (tmp_path / "receipts" / "mcp_call_receipts.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 60
    assert verify_mcp_call_receipt_log(tmp_path / "receipts").overall_status == "passed"
