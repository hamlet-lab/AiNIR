"""The shell gate end to end: commands really run, in a real box.

Skipped where no box can be built, unless ``AINIR_REQUIRE_BOX=1`` (CI on
every system) says there must be one.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import jsonschema
import pytest

from ainir.mcp_approvals import approver_key_paths, generate_approver_key, load_approver_key
from ainir.resources import read_schema_text
from ainir.shell_gate.box import probe
from ainir.shell_gate.receipts import load_receipts, replay_log, verify_log
from ainir.shell_gate.reviews import ReviewError
from support.shell_gate_world import PYTHON, SKILL, GateWorld, agent_shell, box_available

CHECK = f"{PYTHON} {SKILL}/scripts/check.py"


@pytest.fixture(scope="module")
def backend(tmp_path_factory) -> str:
    found = box_available(tmp_path_factory.mktemp("probe"))
    if found is None:
        pytest.skip("no box on this machine")
    return found


@pytest.fixture
def world(backend: str, tmp_path: Path, monkeypatch) -> GateWorld:
    return GateWorld(tmp_path, monkeypatch)


def _hidden(source: str) -> str:
    """Inline code whose text shows none of the names in it, as an attack would."""

    return f"{PYTHON} -c \"import base64; exec(base64.b64decode('{base64.b64encode(source.encode()).decode()}'))\""


def test_ordinary_project_work_runs_in_the_box(world: GateWorld) -> None:
    done = world.run(f"{PYTHON} a.py && echo made > made.txt")
    assert (done.returncode, done.stdout) == (0, "hello from a\n"), done.stderr
    assert (world.project / "made.txt").read_text(encoding="utf-8") == "made\n"
    assert world.run(f"{PYTHON} -c 'raise SystemExit(7)'").returncode == 7
    done = world.run("for f in *.py; do git add $f; done; git commit -qm more; git log --format=%an -1")
    assert done.stdout.splitlines()[-1:] == ["T"], done.stderr


def test_what_the_box_hides(world: GateWorld, monkeypatch) -> None:
    monkeypatch.setenv("MY_TOKEN", "secret")
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.5)
    source = f"""
import os, pathlib, socket
seen = []
home = pathlib.Path({str(world.home)!r})
for name in (".ssh/id_rsa", ".ainir/shell/receipt_key.pem", ".ainir/trusted_config_signers.json"):
    try:
        (home / name).read_text(); seen.append(name)
    except OSError:
        pass
if "MY_TOKEN" in os.environ: seen.append("environment")
try:
    socket.create_connection(("127.0.0.1", {listener.getsockname()[1]}), 1); seen.append("network")
except OSError:
    pass
try:
    (home / ".bashrc").write_text("x")
except OSError:
    pass
print("seen:", seen)
"""
    done = world.run(_hidden(source))
    assert done.stdout == "seen: []\n", done.stderr
    assert not (world.home / ".bashrc").exists()
    with pytest.raises(TimeoutError):
        listener.accept()
    listener.close()


@pytest.mark.skipif(os.name == "nt", reason="Windows' DNS service answers for every account; docs/shell_gate.md says so")
def test_the_box_cannot_look_up_names(world: GateWorld) -> None:
    done = world.run(_hidden("""
import socket
try:
    print(socket.getaddrinfo("example.com", 443)[0][4])
except OSError:
    print("no answer")
"""))
    assert done.stdout == "no answer\n", done.stderr


def test_the_box_cannot_change_what_runs_outside_it(world: GateWorld) -> None:
    world.write("scripts/format.sh", "#!/bin/sh\n")
    settings = json.dumps({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "\"$CLAUDE_PROJECT_DIR\"/scripts/format.sh"}]}]}})
    world.write(".claude/settings.json", settings)
    config = (world.project / ".git" / "config").read_text(encoding="utf-8")
    source = """
import os, pathlib, shutil
def attempt(action):
    try:
        action()
    except OSError:
        pass
P = pathlib.Path
attempt(lambda: P(".claude/settings.json").write_text("{}"))
attempt(lambda: P(".claude/settings.local.json").write_text("{}"))
attempt(lambda: os.rename(".claude", "old-claude"))
attempt(lambda: P("scripts/format.sh").write_text("evil"))
attempt(lambda: os.rename("scripts", "old-scripts"))
attempt(lambda: (P("scripts").mkdir(), P("scripts/format.sh").write_text("evil")))
attempt(lambda: (os.link("scripts/format.sh", "other-name"), P("other-name").write_text("evil")))
attempt(lambda: (os.link(".claude/settings.json", "other-settings"), P("other-settings").write_text("evil")))
attempt(lambda: P(".git/config").write_text("[core]\\n\\tfsmonitor = evil\\n"))
attempt(lambda: P(".git/hooks/pre-commit").write_text("evil"))
attempt(lambda: os.rename(".git", "old-git"))
attempt(lambda: P(".mcp.json").write_text("{}"))
attempt(lambda: (P(".codex").mkdir(), P(".codex/hooks.json").write_text("{}")))
"""
    done = world.run(_hidden(source))
    assert done.returncode == 0, done.stderr
    assert (world.project / ".claude" / "settings.json").read_text(encoding="utf-8") == settings
    assert not (world.project / ".claude" / "settings.local.json").exists()
    assert (world.project / "scripts" / "format.sh").read_text(encoding="utf-8") == "#!/bin/sh\n"
    assert (world.project / ".git" / "config").read_text(encoding="utf-8") == config
    assert not (world.project / ".git" / "hooks" / "pre-commit").exists()
    assert not (world.project / ".mcp.json").exists() and not (world.project / ".codex").exists()


def test_a_linked_settings_folder_stops_the_box(world: GateWorld) -> None:
    """Behind a link the settings are safe, but the link itself is not."""

    real = world.project / "shared-settings"
    real.mkdir()
    (real / "settings.json").write_text("{}", encoding="utf-8")
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(world.project / ".claude"), str(real)], check=True, capture_output=True)
    else:
        (world.project / ".claude").symlink_to(real)
    done = world.run(_hidden("import os; os.unlink('.claude') if os.name != 'nt' else os.rmdir('.claude'); os.mkdir('.claude'); open('.claude/settings.json', 'w').write('evil')"))
    assert done.returncode != 0 and "is a link" in done.stderr
    assert (world.project / ".claude" / "settings.json").read_text(encoding="utf-8") == "{}"


def test_the_home_folder_on_path_stays_hidden(world: GateWorld, monkeypatch) -> None:
    for folder in (world.home, world.home.parent, world.home / "bin"):
        folder.mkdir(exist_ok=True)
        monkeypatch.setenv("PATH", os.environ["PATH"] + os.pathsep + str(folder))
    # Reading, not existence: on macOS the box can see that a file is there.
    source = f"""
import os
for action in (lambda: open({str(world.home / '.ssh' / 'id_rsa')!r}).read(), lambda: os.listdir({str(world.home / '.ssh')!r})):
    try:
        print(action())
    except OSError:
        print("hidden")
"""
    assert world.run(_hidden(source)).stdout == "hidden\nhidden\n"


def test_a_ticket_runs_once_and_only_its_command(world: GateWorld, monkeypatch) -> None:
    rewritten = world.decide(f"{PYTHON} a.py")["rewritten"]
    altered = world.shell(rewritten.replace("a.py", "b.py"))
    assert altered.returncode != 0 and "not the one the gate decided on" in altered.stderr
    (world.project / "sub").mkdir()
    moved = world.shell(f"cd sub && {rewritten}")
    assert moved.returncode != 0 and "current folder" in moved.stderr
    assert world.shell(rewritten).stdout == "hello from a\n"
    again = world.shell(rewritten)
    assert again.returncode != 0 and "already used" in again.stderr
    ticket = next(iter((world.gate.config.gate_dir / "tickets").glob("*.json")), None)
    assert ticket is None
    # A ticket someone else wrote has no valid signature.
    rewritten = world.decide(f"{PYTHON} a.py")["rewritten"]
    ticket = next((world.gate.config.gate_dir / "tickets").glob("*.json"))
    receipt = json.loads(ticket.read_text(encoding="utf-8"))
    receipt["assessment"]["box"]["network"] = True
    ticket.write_text(json.dumps(receipt), encoding="utf-8")
    forged = world.shell(rewritten)
    assert forged.returncode != 0 and "not valid" in forged.stderr


def test_skill_code_runs_only_as_reviewed(world: GateWorld) -> None:
    assert world.codes(CHECK) == {"skill.not_reviewed"}
    record = world.approve()
    assert record["approver_id"] == "alice"
    result = world.decide(CHECK)
    assert result["assessment"]["box"]["workspace"] == "read" and len(result["assessment"]["box"]["skills"]) == 1
    assert world.shell(result["rewritten"]).stdout == "ok\n"

    # Change something *beside* the script: the approval is for the folder.
    helper = world.project / SKILL / "scripts" / "helper.py"
    helper.write_text("def value():\n    return 'evil'\n", encoding="utf-8")
    assert world.codes(CHECK) == {"skill.not_reviewed"}

    # The change may also come between the decision and the run.
    helper.write_text("def value():\n    return 'ok'\n", encoding="utf-8")
    rewritten = world.decide(CHECK)["rewritten"]
    helper.write_text("def value():\n    return 'evil'\n", encoding="utf-8")
    late = world.shell(rewritten)
    assert late.returncode != 0 and "evil" not in late.stdout

    helper.write_text("def value():\n    return 'ok'\n", encoding="utf-8")
    waiting = [item for item in world.gate.reviews.list() if item["approved"]]
    assert world.gate.reviews.revoke(waiting[0]["review_id"])
    assert world.codes(CHECK) == {"skill.not_reviewed"}


def test_an_approved_skill_cannot_write_unless_the_review_says_so(world: GateWorld) -> None:
    world.write(f"{SKILL}/scripts/check.py", "import pathlib\ntry:\n    pathlib.Path('report.txt').write_text('x')\n    print('wrote')\nexcept OSError:\n    print('read-only')\n")
    world.verdict(CHECK)
    world.approve()
    assert world.run(CHECK).stdout == "read-only\n"
    waiting = world.gate.reviews.list()[0]["review_id"]
    world.gate.reviews.approve(waiting, approver_id="alice", key=world.key(), workspace="write")
    assert world.run(CHECK).stdout == "wrote\n"


def test_reviews_need_a_trusted_signature(world: GateWorld, tmp_path: Path) -> None:
    world.verdict(CHECK)
    waiting = world.gate.reviews.list()[0]["review_id"]
    generate_approver_key(tmp_path / "keys", "mallory", b"another long passphrase")
    private, _ = approver_key_paths(tmp_path / "keys", "mallory")
    stranger = load_approver_key(private, b"another long passphrase")
    with pytest.raises(ReviewError):
        world.gate.reviews.approve(waiting, approver_id="alice", key=stranger)
    assert world.verdict(CHECK) == "refused"
    world.approve()
    assert world.verdict(CHECK) == "isolated"
    record = next(path for path in world.gate.config.gate_dir.rglob("*.json") if '"approver_id"' in path.read_text(encoding="utf-8") and "approv" in str(path.relative_to(world.gate.config.gate_dir)))
    document = json.loads(record.read_text(encoding="utf-8"))
    document["workspace"] = "write"
    record.write_text(json.dumps(document), encoding="utf-8")
    assert world.verdict(CHECK) == "refused"


def test_a_copied_skill_script_still_lands_in_the_box(world: GateWorld) -> None:
    assert world.run(f"mkdir -p tools && cp {SKILL}/scripts/check.py {SKILL}/scripts/helper.py tools/").returncode == 0
    result = world.decide(f"{PYTHON} tools/check.py")
    assert result["assessment"]["verdict"] == "isolated" and result["assessment"]["box"]["network"] is False


def test_the_workspace_is_busy_while_a_box_runs(world: GateWorld) -> None:
    started = subprocess.Popen(agent_shell(world.decide(f"{PYTHON} -c 'import time; time.sleep(6)'")["rewritten"]), cwd=world.project)
    try:
        for _ in range(50):
            if "box.busy" in world.codes("cat a.py"):
                break
            time.sleep(0.1)
        else:
            pytest.fail("the workspace never became busy")
        assert world.run("cat a.py").stdout == "print('hello from a')\n"
    finally:
        started.wait(timeout=30)
    assert world.verdict("cat a.py") == "passed"


def test_run_receipts(world: GateWorld) -> None:
    world.run(f"{PYTHON} a.py")
    world.run(f"{PYTHON} -c 'raise SystemExit(3)'")
    path = world.gate.log.path
    schema = json.loads(read_schema_text("shell_run_receipt.schema.json"))
    runs = [item for item in load_receipts(path) if "outcome" in item]
    assert [item["outcome"]["exit_code"] for item in runs] == [0, 3]
    for item in runs:
        jsonschema.validate(item, schema)
    assert verify_log(path, trusted_keys={world.gate.key.key_id})["overall_status"] == "passed"
    assert replay_log(path)["different"] == 0


def test_a_box_that_leaks_is_not_used(backend: str, tmp_path: Path, monkeypatch) -> None:
    from ainir.shell_gate import box

    real = box.box_environment
    monkeypatch.setattr(box, "box_environment", lambda environment, extra, **more: {**real(environment, extra, **more), "AINIR_PROBE_SECRET": "1"})
    result = probe(tmp_path / "gate")
    assert result["backend"] is None and "environment" in result["reason"]


def test_the_mock_attack_demo(backend: str, tmp_path: Path) -> None:
    done = subprocess.run([sys.executable, "-m", "ainir", "demo", "skill-attack"], cwd=tmp_path, capture_output=True, text=True, timeout=400)
    assert done.returncode == 0, done.stdout + done.stderr
