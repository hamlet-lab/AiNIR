"""``ainir shell …``: set up, inspect and run the shell gate."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, Sequence


def add_parser(sub: Any) -> None:
    shell = sub.add_parser("shell", help="gate a coding agent's shell commands before they run")
    commands = shell.add_subparsers(dest="shell_command", required=True)

    def paths(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--config", default=None, help="signed gate configuration (default: ~/.ainir/shell/gate.json)")
        parser.add_argument("--trust-file", default=None, help="who may sign it (default: ~/.ainir/trusted_config_signers.json)")

    init = commands.add_parser("init", help="sign a gate configuration for a workspace and connect it to a coding agent")
    paths(init)
    init.add_argument("--workspace", action="append", required=True, help="a project folder the agent works in (repeatable)")
    init.add_argument("--approver", required=True, help="your approver id; a key is created if you have none")
    init.add_argument("--agent", choices=["claude-code", "codex"], default="claude-code")
    init.add_argument("--settings", default=None, help="settings file to write (default: .claude/settings.local.json or .codex/hooks.json in the first workspace)")
    init.add_argument("--print-only", action="store_true", help="print the agent's hook settings instead of writing them")
    init.add_argument("--network-host", action="append", default=[], help="a host reviewed download commands may contact (repeatable)")
    init.add_argument("--network-task", action="append", default=[], help="a command that may use the network inside the box, for example 'npm test' (repeatable)")
    init.add_argument("--read-path", action="append", default=[], help="a folder outside the workspace reviewed commands may read (repeatable)")
    init.add_argument("--toolchain", action="append", default=[], help="a folder the box should show read-only (repeatable)")
    init.add_argument("--env", action="append", default=[], help="an environment variable the box should keep (repeatable)")
    init.add_argument("--allow-isolated", action="store_true", help="do not ask for permission again when a command runs in the box")

    hook = commands.add_parser("hook", help="answer one hook event on stdin (the agent starts this)")
    paths(hook)
    hook.add_argument("--agent", choices=["claude-code", "codex"], default="claude-code")

    run = commands.add_parser("run", help="run one command the gate decided to isolate (the hook writes this)")
    paths(run)
    run.add_argument("--ticket", required=True)
    run.add_argument("original", nargs=argparse.REMAINDER)

    check = commands.add_parser("check", help="show the verdict on a command without running or recording it")
    paths(check)
    check.add_argument("text", help="the command, as one argument")
    check.add_argument("--powershell", action="store_true")
    check.add_argument("--json", action="store_true")

    setup = commands.add_parser("box-setup", help="Windows: make the box, once (asks for an administrator)")
    action = setup.add_mutually_exclusive_group()
    action.add_argument("--remove", action="store_true", help="undo it")
    action.add_argument("--request", action="store_true", help="only write the request, for an administrator to apply")
    action.add_argument("--apply", metavar="FILE", default=None, help="the administrator's part of a request")
    action.add_argument("--finish", metavar="FILE", default=None, help="take over a request that an administrator applied")
    action.add_argument("--remove-for", metavar="SID", default=None, help=argparse.SUPPRESS)
    setup.add_argument("--opened", metavar="FILE", default=None, help=argparse.SUPPRESS)

    doctor = commands.add_parser("doctor", help="check the configuration, the box and the agent's settings")
    paths(doctor)

    review = commands.add_parser("review", help="read and approve the code of a skill")
    answers = review.add_subparsers(dest="review_command", required=True)
    paths(answers.add_parser("list", help="skills that were refused or approved"))
    show = answers.add_parser("show", help="every file of the skill, and where to read closely")
    paths(show)
    show.add_argument("review_id")
    approve = answers.add_parser("approve", help="let this exact content run in the box")
    paths(approve)
    approve.add_argument("review_id")
    approve.add_argument("--approver", required=True)
    approve.add_argument("--approver-key", default=None)
    approve.add_argument("--workspace", choices=["read", "write"], default="read", help="what it may do to the workspace (default: read)")
    approve.add_argument("--note", default=None)
    revoke = answers.add_parser("revoke", help="withdraw an approval")
    paths(revoke)
    revoke.add_argument("review_id")

    receipts = commands.add_parser("receipts", help="check or replay the gate's receipts")
    checks = receipts.add_subparsers(dest="receipts_command", required=True)
    for name, text in (("verify", "signatures, hash chain, box runs and reviews"), ("replay", "decide every command again from its recorded facts")):
        item = checks.add_parser(name, help=text)
        paths(item)
        item.add_argument("path", nargs="?", default=None, help="receipt log or folder (default: the gate's own)")
        item.add_argument("--json", action="store_true")
        if name == "verify":
            item.add_argument("--trusted-key", action="append", default=[], help="receipt public key to require (default: the gate's own)")


def _locations(args: argparse.Namespace) -> tuple[Path, Path]:
    from ..mcp_proxy_config import default_trust_file
    from .policy import CONFIG_NAME, default_gate_dir

    config = Path(args.config) if args.config else default_gate_dir() / CONFIG_NAME
    trust = Path(args.trust_file) if args.trust_file else default_trust_file()
    return config, trust


def _gate(args: argparse.Namespace) -> Any:
    from .gate import Gate
    from .policy import load_gate_config

    config, trust = _locations(args)
    return Gate(load_gate_config(config, trust), config_path=config, trust_file=trust)


def run_shell(args: argparse.Namespace) -> int:
    if args.shell_command == "hook":
        from .hook import main

        config, trust = _locations(args)
        return main(str(config), str(trust), args.agent)
    try:
        return {
            "init": _init, "run": _run, "check": _check, "doctor": _doctor, "review": _review, "receipts": _receipts, "box-setup": _box_setup,
        }[args.shell_command](args)
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"ainir shell {args.shell_command}: {exc}", file=sys.stderr)
        return 2


def _installed_inside(workspaces: Sequence[str]) -> str | None:
    """A workspace that holds AiNIR itself.  What the agent runs in the box
    can change the workspace, so it could change the gate."""

    own = [os.path.realpath(__file__), os.path.realpath(sys.prefix), os.path.abspath(sys.executable)]
    for workspace in workspaces:
        root = os.path.realpath(os.path.expanduser(workspace)).rstrip(os.sep) + os.sep
        if any((path + os.sep).startswith(root) for path in own):
            return workspace
    return None


def _init(args: argparse.Namespace) -> int:
    import getpass
    import shlex

    from ..mcp_approvals import approver_key_paths, generate_approver_key, load_approver_key
    from ..mcp_proxy_config import add_trusted_signer
    from ..signing import load_or_create_signing_key
    from .hook import hook_settings, install
    from .policy import build_gate_config, build_policy, sign_gate_config, write_gate_config

    inside = _installed_inside(args.workspace)
    if inside:
        raise ValueError(f"AiNIR is installed inside {inside}, where the agent could change it; install it somewhere else, for example with pipx")
    config_path, trust_file = _locations(args)
    base = config_path.resolve().parent
    private, public = approver_key_paths(trust_file.resolve().parent / "approvers", args.approver)
    if not private.exists():
        first = getpass.getpass(f"New passphrase for approver {args.approver}: ")
        if first != getpass.getpass("Repeat passphrase: "):
            raise ValueError("the passphrases do not match")
        passphrase = first.encode("utf-8")
        generate_approver_key(private.parent, args.approver, passphrase)
        print(f"created approver key {private}")
    else:
        passphrase = getpass.getpass(f"Passphrase for approver {args.approver}: ").encode("utf-8")
    key = load_approver_key(private, passphrase)
    receipt_key, _ = load_or_create_signing_key(base / "receipt_key.pem")
    config = build_gate_config(
        workspaces=args.workspace, gate_dir=base, receipt_key=receipt_key, approvers={args.approver: public},
        policy=build_policy(
            network_hosts=args.network_host, network_tasks=[shlex.split(item) for item in args.network_task], read_paths=args.read_path,
            toolchain_paths=args.toolchain, environment=args.env, allow_isolated=args.allow_isolated,
        ),
    )
    add_trusted_signer(trust_file, args.approver, public)
    write_gate_config(config_path, sign_gate_config(config, approver_id=args.approver, key=key))
    print(f"signed gate configuration: {config_path}")
    if args.print_only:
        print(json.dumps({"hooks": hook_settings(args.agent, str(config_path.resolve()), str(trust_file.resolve()))}, indent=2))
    else:
        root = Path(config["workspaces"][0]) if len(config["workspaces"]) == 1 else Path(os.path.realpath(args.workspace[0]))
        default = root / (".claude/settings.local.json" if args.agent == "claude-code" else ".codex/hooks.json")
        written = install(args.agent, Path(args.settings) if args.settings else default, str(config_path.resolve()), str(trust_file.resolve()))
        print(f"connected {args.agent}: {written}")
    return _doctor(args)


def _run(args: argparse.Namespace) -> int:
    original = args.original[1:] if args.original[:1] == ["--"] else args.original
    return _gate(args).run_ticket(args.ticket, original[0] if len(original) == 1 else "" if original else None)


def _check(args: argparse.Namespace) -> int:
    from .hook import explain

    result = _gate(args).decide(args.text, os.getcwd(), dialect="powershell" if args.powershell else "bash", record=False)
    if args.json:
        print(json.dumps(result["assessment"], indent=2, ensure_ascii=False))
    else:
        print(f"{result['assessment']['verdict']}: {explain(result)}")
    return {"passed": 0, "isolated": 0, "refused": 2}[result["assessment"]["verdict"]]


def _box_setup(args: argparse.Namespace) -> int:
    if os.name != "nt":
        raise ValueError("only the Windows box needs setting up; here the gate uses bubblewrap or sandbox-exec")
    return _windows_setup(args)  # pragma: no cover - Windows CI


def _windows_setup(args: argparse.Namespace) -> int:  # pragma: no cover - Windows CI
    from . import windows_box as box
    from ..winacl import current_user_sid
    from .box import toolchain_folders

    own = ["-I", "-m", "ainir", "shell", "box-setup"]
    if args.apply:
        box.apply_request(Path(args.apply))
        return 0
    if args.remove_for:
        box.remove(args.remove_for, Path(args.opened))
        return 0
    if args.remove:
        print("AiNIR will remove its two accounts, their network filter and every access entry it made for them.")
        code = _as_administrator(box, [*own, "--remove-for", current_user_sid(), "--opened", str(box.opened_path())])
        if code == 0:
            for line in box.forget():
                print(f"could not take back an entry on {line}")
            print("removed; commands that need the box are refused again")
        return code
    if args.finish:
        request = Path(args.finish)
    else:
        home = os.path.realpath(str(Path.home()))
        request = box.make_request([*toolchain_folders(os.environ, home, home), os.path.dirname(box.base_python())])
        print("The box is a Windows account of its own that cannot open your files or connect to anything.")
        print("Making it needs an administrator once: two local accounts, a network filter that names one of them,")
        print("and an entry on each fixed drive that hides it from them. 'ainir shell box-setup --remove' undoes it.")
        if args.request:
            print(f"\nAn administrator runs:  ainir shell box-setup --apply \"{request}\"")
            print(f"Then you run:           ainir shell box-setup --finish \"{request}\"")
            return 0
        if _as_administrator(box, [*own, "--apply", str(request)]):
            request.unlink(missing_ok=True)
            raise ValueError("the administrator's part failed; nothing changed for the gate")
    box.finish_request(request)
    return _try_box(args)


def _as_administrator(box: Any, arguments: list[str]) -> int:  # pragma: no cover - Windows CI
    import subprocess

    if box.is_administrator():
        return subprocess.run([sys.executable, *arguments]).returncode
    return box.run_as_administrator(arguments)


def _try_box(args: argparse.Namespace) -> int:  # pragma: no cover - Windows CI
    from .box import probe
    from .policy import default_gate_dir

    print("trying it (the first time, Windows prepares the account)")
    result = probe(default_gate_dir())
    print(f"box: {result['backend']}, and it holds" if result["backend"] else f"box: none: {result['reason']}")
    return 0 if result["backend"] else 1


def _doctor(args: argparse.Namespace) -> int:
    from .box import probe

    gate = _gate(args)
    print(f"configuration: signed by {gate.config.signer_id}")
    for root in gate.config.workspaces:
        print(f"workspace:     {root}")
    box = probe(gate.config.gate_dir)
    if box["backend"]:
        print(f"box:           {box['backend']} (tried: no home folder, no network, no secrets from the environment, settings read-only)")
        if box["backend"] == "windows-account":
            print("               Windows still looks up names for the box, and a name can carry data out. WSL2 has no such gap.")
    else:
        print(f"box:           none: {box['reason']}")
        print("               Commands the gate cannot prove are refused until there is one; see docs/shell_gate.md.")
    from .facts import agent_programs

    for command in agent_programs(gate.config.workspaces, os.path.realpath(str(Path.home())))["commands"]:
        print(f"outside:       {command[:160]}")
        print("               Your agent's settings start this on the machine itself. The file it names is protected, but not what")
        print("               that file loads. If it runs project code (npm, npx, a test runner), a boxed command could change that code.")
    version = _claude_version()
    if version:
        known = tuple(int(part) for part in version.split("."))
        print(f"Claude Code:   {version}")
        if known < (2, 1, 295):
            print("               Too old: if the hook cannot start, this version runs the command anyway. Update to 2.1.332 or later.")
        elif known < (2, 1, 332):
            print("               Commands a skill runs while it loads do not reach hooks in this version. Update to 2.1.332 or later.")
    return 0 if box["backend"] else 1


def _claude_version() -> str | None:
    import re
    import shutil
    import subprocess

    program = shutil.which("claude")
    if not program:
        return None
    try:
        done = subprocess.run([program, "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.match(r"(\d+\.\d+\.\d+)", done.stdout.strip())
    return match.group(1) if match else None


def _review(args: argparse.Namespace) -> int:
    from .reviews import describe_tree
    from .trees import tree_digest

    gate = _gate(args)
    if args.review_command == "list":
        items = gate.reviews.list()
        for item in items:
            print(f"{item['review_id']}  {'approved' if item['approved'] else 'waiting '}  {item['file_count']} files  {item['root']}")
        if not items:
            print("no reviews")
        return 0
    if args.review_command == "revoke":
        print("withdrawn" if gate.reviews.revoke(args.review_id) else "there was no approval")
        return 0
    request = gate.reviews.request(args.review_id)
    if tree_digest(request["root"]) != request["tree_sha256"]:
        raise ValueError("the folder changed since this review was opened, so it needs a new one; ask the agent to run the command again")
    if args.review_command == "show":
        _show_review(request, describe_tree(request["root"]))
        return 0
    import getpass

    from ..mcp_approvals import approver_key_paths, load_approver_key

    _show_review(request, describe_tree(request["root"]))
    access = "read" if args.workspace == "read" else "read and change"
    print(f"\nIf you approve, exactly these files may run in the box, where they can {access} the workspace and reach no network and no home folder.")
    if os.name == "nt":
        print("On Windows they could still send small pieces of what they read out through name lookups.")
    if input("Have you read the files, and do you approve them? [y/N] ").strip().lower() != "y":
        print("not approved")
        return 1
    trust = _locations(args)[1]
    key_path = Path(args.approver_key) if args.approver_key else approver_key_paths(trust.resolve().parent / "approvers", args.approver)[0]
    key = load_approver_key(key_path, getpass.getpass(f"Passphrase for approver {args.approver}: ").encode("utf-8"))
    record = gate.reviews.approve(args.review_id, approver_id=args.approver, key=key, workspace=args.workspace, note=args.note)
    print(f"approved: {record['skill_name']} ({record['file_count']} files, workspace {record['workspace']}) by {record['approver_id']}")
    return 0


def _show_review(request: dict[str, Any], files: Sequence[dict[str, Any]]) -> None:
    print(f"skill folder:  {request['root']}")
    print(f"first command: {request['first_command'].splitlines()[0][:200] if request['first_command'] else ''}")
    print(f"content hash:  {request['tree_sha256']}")
    for item in files:
        notes = []
        if not item["text"]:
            notes.append("not text")
        elif (item["longest_line"] or 0) > 1000:
            notes.append(f"has a line of {item['longest_line']:,} characters")
        if item["bundled_dependency"]:
            notes.append("a dependency shipped inside the skill")
        print(f"  {item['bytes']:>9,} bytes  {item['path']}{'   <- ' + ', '.join(notes) if notes else ''}")


def _receipts(args: argparse.Namespace) -> int:
    from ..signing import trusted_key_ids
    from .receipts import replay_log, verify_log

    gate = _gate(args) if not args.path or not getattr(args, "trusted_key", None) else None
    path = args.path or str(gate.log.path)
    if args.receipts_command == "verify":
        keys = trusted_key_ids(args.trusted_key) if args.trusted_key else {gate.key.key_id}
        report = verify_log(path, trusted_keys=keys, trusted_approvers=gate.config.trusted_approvers() if gate else None)
    else:
        report = replay_log(path)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        failures = report.pop("failures")
        print(", ".join(f"{key}: {value}" for key, value in report.items() if key != "signer_key_ids"))
        for item in failures:
            print(f"  #{item.get('index', '-')} {item['receipt_id']}: {item['detail']}")
    return 0 if report["overall_status"] == "passed" else 2


def fast_main(argv: Sequence[str]) -> int:
    """``ainir shell hook`` and ``run`` start before every command, so they
    skip loading the rest of the CLI."""

    parser = argparse.ArgumentParser(prog="ainir")
    add_parser(parser.add_subparsers(dest="command", required=True))
    return run_shell(parser.parse_args(list(argv)))


__all__ = ["add_parser", "fast_main", "run_shell"]
