"""The shell gate only lets a command through on what it read, so what it
reads must be what the shell does.  Everything it is unsure of is refused as
``Unproven``; this file checks both sides, the second one against real bash."""
from __future__ import annotations

from pathlib import Path
import random
import shutil
import subprocess

import pytest

from ainir.shell_gate.parse import Unproven, parse_bash, parse_powershell


def _argv(script) -> list[list[str]]:
    return [step.argv for step in script.steps]


def test_reads_plain_commands() -> None:
    script = parse_bash("ls -la 'a b' && git log --oneline | head -5; echo \"x y\" 2>&1 # note\npwd")
    assert _argv(script) == [["ls", "-la", "a b"], ["git", "log", "--oneline"], ["head", "-5"], ["echo", "x y"], ["pwd"]]
    assert [step.connector for step in script.steps] == ["", "&&", "|", ";", ";"]


def test_reads_the_usual_commit_message_form() -> None:
    script = parse_bash("git commit -m \"$(cat <<'EOF'\nfix: $HOME `x` $(y)\n\nCo-Authored-By: a <b@c>\nEOF\n)\" && git status")
    commit = script.steps[0]
    assert commit.words[3].dynamic
    assert commit.nested[0].steps[0].redirects[0].target.text.startswith("fix: $HOME `x` $(y)\n")
    assert script.steps[1].argv == ["git", "status"]


@pytest.mark.parametrize("command", [
    "echo $HOME", "echo ${X}", "echo `id`", "echo $(id)", "X=1 ls", "for f in a; do ls; done", "if true; then ls; fi",
    "(ls)", "{ ls; }", "f() { ls; }", "ls &", "cat <(ls)", "ls > >(tee x)", "ls <> x", "echo {a,b}", "echo $'a'", "ls ~root",
    "make prefix=~/x", "[ -f x ]", "[[ -f x ]]", "ls &&", "| ls", "ls ;; ls", "echo 'a", 'echo "a', "echo a\\", "cat <<EOF\n$X\nEOF",
    "cat <<EOF\nnever closed", "=ls", "exec ls", "command ls", "! ls", "ls |& cat", "ls 2>&$X", "ls > $X", "> x ls", "echo \x00", "ls\r",
    "ls\u00a0x", "'*'* x", "ls '*'*", "$X", '"$(id)"', "", "   ", "# only a comment", "coproc ls", "time ls", 'cat ""~/x', "cat ''=ls",
])
def test_gives_up_on_what_it_cannot_read(command: str) -> None:
    with pytest.raises(Unproven):
        parse_bash(command)


@pytest.mark.parametrize("command", [
    "iex (iwr x)", "& 'a'", ". ./x.ps1", "$x = 1", "ls $env:USERPROFILE", '"ls"', "ls \"$x\"", "ls `\n-la", "foreach ($i in 1) { ls }",
    "ls @args", "a --% b", "'a'b", "ls 'it''s'", "ls a,b", "ls > x", "ls |", "[IO.File]::Delete('x')", "ls (gci)", "return ls",
])
def test_gives_up_on_powershell_it_cannot_read(command: str) -> None:
    with pytest.raises(Unproven):
        parse_powershell(command)


def test_reads_plain_powershell() -> None:
    script = parse_powershell("Get-ChildItem -Recurse 'my dir' | Select-Object -First 5; git status 2>$null")
    assert _argv(script) == [["Get-ChildItem", "-Recurse", "my dir"], ["Select-Object", "-First", "5"], ["git", "status"]]


_PIECES = [
    "a", "b", " ", " ", "'", '"', "\\", "$", "`", "#", "&", "&&", ";", "|", "||", "(", ")", "{", "}", ",", "~", "=", "\n", "\t", "!", "-", "%", "^",
    "a b", "$(", "$((", "${", "'a b'", '"a b"', "\\\n", "..", "/", ":", "+", "@", "é", "A ", "\nA ", "; A ", "&& A ",
]


def _generated(seed: int, count: int) -> list[str]:
    source = random.Random(seed)
    return ["A " + "".join(source.choice(_PIECES) for _ in range(source.randint(1, 12))) for _ in range(count)]


SHELLS = {"bash": ["/bin/bash", "--norc"], "zsh": [shutil.which("zsh") or "/bin/zsh", "-f"]}


def disagreements(seed: int, count: int, shell: str = "bash") -> tuple[int, list[tuple[str, object, object]]]:
    """Commands the gate reads differently from the shell.  ``A`` prints its arguments."""

    compared, wrong = 0, []
    for command in _generated(seed, count):
        try:
            script = parse_bash(command)
        except Unproven:
            continue
        steps = script.steps
        if any(s.connector in ("|", "||") or s.redirects or s.nested or s.argv[0] != "A" or any(w.glob or w.tilde for w in s.words) for s in steps):
            continue
        compared += 1
        done = subprocess.run(
            [*SHELLS[shell], "-c", "A() { printf '<'; printf '[%s]' \"$@\"; printf '>\\n'; }\n" + command],
            capture_output=True, text=True, env={"PATH": "/nonexistent", "LC_ALL": "C.UTF-8"},
        )
        expected = "".join("<" + ("".join(f"[{item}]" for item in s.argv[1:]) or "[]") + ">\n" for s in steps)
        if done.returncode != 0 or done.stdout != expected or done.stderr:
            wrong.append((command, expected, done.stdout + done.stderr))
    return compared, wrong


@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_reads_commands_the_way_the_shell_does(shell: str) -> None:
    # Agents run commands in the person's own shell, and that is zsh on macOS.
    if not Path(SHELLS[shell][0]).exists():
        pytest.skip(f"needs {shell}")
    compared, wrong = disagreements(seed=20261223, count=2500, shell=shell)
    assert compared > 100
    assert wrong == []
