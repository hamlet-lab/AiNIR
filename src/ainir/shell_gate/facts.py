"""What the gate observes on this machine, recorded so a verdict can be replayed.

``assess`` never touches the machine itself.  It asks a *facts* object, and
that object is either :class:`LiveFacts`, which looks and writes down what it
saw, or :class:`RecordedFacts`, which only answers from a receipt.  The same
code therefore decides live and in replay, and a receipt holds everything the
decision rested on.
"""
from __future__ import annotations

import glob as globbing
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unicodedata
from typing import Any, Mapping, Sequence

from ..canonical import canonical_json
from .trees import SkillTreeError, find_skill_root, tree_digest

MAX_GLOB_MATCHES = 500

# Files in a workspace that decide how the agent, git or an editor behaves.
# Whoever can write them can run code outside the box or switch the gate off.
PROTECTED_IN_WORKSPACE = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks",
    ".codex",
    ".cursor/hooks.json",
    ".cursor/mcp.json",
    ".mcp.json",
    ".git/config",
    ".git/hooks",
)
_SYSTEM_ROOTS_POSIX = (
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/opt", "/etc", "/nix/store", "/Library", "/System",
    "/Applications", "/private/etc", "/snap",
)

# Settings of a repository's own git configuration that cannot name a program
# to run or a file to include.  Any other key makes the repository "not
# plain", and git then runs in the box.
_PLAIN_GIT_KEYS = re.compile(
    r"^(?:core\.(?:repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode|symlinks|autocrlf|eol|safecrlf|quotepath|longpaths|compression|filesystemcache|preloadindex|untrackedcache|checkstat|trustctime)"
    r"|user\.(?:name|email|signingkey|useconfigonly)"
    r"|remote\..+\.(?:url|fetch|pushurl|promisor|partialclonefilter|tagopt|prune|gh-resolved)"
    r"|branch\..+\.(?:remote|merge|rebase|pushremote|description|vscode-merge-base|github-pr-owner-number|gh-merge-base)"
    r"|branch\.(?:autosetupmerge|autosetuprebase|sort)"
    r"|gc\.[a-z]+|push\.(?:default|autosetupremote|followtags)|pull\.(?:rebase|ff)|fetch\.prune|init\.defaultbranch|advice\.[a-z]+|color\.[a-z.]+"
    r"|commit\.gpgsign|tag\.gpgsign|lfs\.repositoryformatversion|lfs\.https?://.+\.(?:access|locksverify)|maintenance\.(?:auto|strategy))$"
)
_PLAIN_REMOTE = re.compile(r"^(?:https?://|ssh://|git@[A-Za-z0-9.-]+:|[A-Za-z0-9_-]+@[A-Za-z0-9.-]+:)", re.A)
_PLAIN_NPMRC = re.compile(
    r"^(?:(?:@[a-z0-9._-]+:)?registry|//.+:(?:_authtoken|_auth|username|_password|email|always-auth)|save-exact|save-prefix|fund|audit|audit-level"
    r"|engine-strict|legacy-peer-deps|strict-peer-deps|package-lock|progress|loglevel|prefer-offline|ignore-scripts|save|access|update-notifier|install-strategy|omit|include)$"
)


class MissingFact(KeyError):
    """A replay asked for something the receipt does not hold."""


def _key(name: str, args: Sequence[Any]) -> str:
    return name + " " + canonical_json(list(args))


class _Facts:
    def ask(self, name: str, *args: Any) -> Any:
        raise NotImplementedError

    def program(self, name: str) -> dict[str, Any]:
        return self.ask("program", name)

    def path(self, value: str, cwd: str) -> dict[str, Any]:
        return self.ask("path", value, cwd)

    def glob(self, pattern: str, cwd: str) -> dict[str, Any]:
        return self.ask("glob", pattern, cwd)

    def git(self, cwd: str) -> dict[str, Any]:
        return self.ask("git", cwd)

    def npm(self, cwd: str) -> dict[str, Any]:
        return self.ask("npm", cwd)

    def skill(self, root: str) -> dict[str, Any]:
        return self.ask("skill", root)

    def box(self) -> dict[str, Any]:
        return self.ask("box")

    def busy(self) -> bool:
        return self.ask("busy")

    def mentions(self, pieces: Sequence[str], cwd: str) -> dict[str, Any]:
        """Skill folders, and files the box hides, that ``pieces`` name.

        ``pieces`` follow from the command, so the key leaves them out."""

        return self.ask("mentions", cwd)


class RecordedFacts(_Facts):
    def __init__(self, recorded: Mapping[str, Any]) -> None:
        self._recorded = dict(recorded)

    def ask(self, name: str, *args: Any) -> Any:
        key = _key(name, args)
        if key not in self._recorded:
            raise MissingFact(key)
        return self._recorded[key]


class LiveFacts(_Facts):
    """Looks at the machine once per question and remembers the answer."""

    def __init__(
        self,
        *,
        roots: Sequence[str],
        gate_dir: str,
        read_paths: Sequence[str] = (),
        search_path: str | None = None,
        approvals: Any = None,
        box_probe: Any = None,
        box_busy: Any = None,
        home: str | None = None,
        temp: str | None = None,
    ) -> None:
        import tempfile

        self.recorded: dict[str, Any] = {}
        self.home = os.path.realpath(home or str(Path.home()))
        self.roots = [os.path.realpath(root) for root in roots]
        self.gate_dir = os.path.realpath(gate_dir)
        self.read_paths = [os.path.realpath(item) for item in read_paths]
        self.search_path = search_path if search_path is not None else os.environ.get("PATH", "")
        self.temp = [os.path.realpath(temp or tempfile.gettempdir())]
        if os.name != "nt" and temp is None:
            self.temp.append(os.path.realpath("/tmp"))
        self._approvals = approvals
        self._box_probe = box_probe
        self._box_busy = box_busy
        self._named_by_settings: list[str] | None = None
        self._skill_roots: dict[str, str | None] = {}

    def ask(self, name: str, *args: Any) -> Any:
        key = _key(name, args)
        if key not in self.recorded:
            value = getattr(self, "_look_" + name)(*args)
            self.recorded[key] = json.loads(canonical_json(value))
        return self.recorded[key]

    # -- where a path is --

    def _zone(self, real: str) -> str:
        if _inside(real, self.gate_dir):
            return "gate"
        # The most specific folder wins: a workspace inside the home folder is
        # the workspace, and so is a temporary folder inside it (Windows).
        known = [
            *(("workspace", item) for item in self.roots),
            *(("readable", item) for item in self.read_paths),
            *(("home", item) for item in [self.home]),
            *(("temp", item) for item in self.temp),
        ]
        inside = [(len(item), -order, zone) for order, (zone, item) in enumerate(known) if _inside(real, item)]
        if inside:
            return max(inside)[2]
        if os.name == "nt":  # pragma: no cover - Windows CI
            system = [os.environ.get(name) for name in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)")]
            return "system" if any(item and _inside(real, item) for item in system) else "other"
        return "system" if any(_inside(real, item) for item in _SYSTEM_ROOTS_POSIX) else "other"

    def _protected(self, real: str) -> str | None:
        """The protected file that writing or removing ``real`` would change."""

        if self._named_by_settings is None:
            self._named_by_settings = agent_programs(self.roots, self.home)["files"]
        for item in self._named_by_settings:
            if _inside(item, real) or _same_file(item, real):
                return os.path.relpath(item, next(root for root in self.roots if _inside(item, root)))
        for root in self.roots:
            for item in PROTECTED_IN_WORKSPACE:
                target = os.path.join(root, *item.split("/"))
                if _inside(real, target) or _inside(target, real) or _same_file(target, real):
                    return item
            # A nested repository has its own configuration and hooks.
            relative = _relative(real, root)
            if relative is not None:
                parts = [part.lower() for part in relative.split(os.sep)]
                if ".git" in parts:
                    rest = parts[parts.index(".git") + 1:]
                    if not rest or rest[0] in ("config", "config.worktree", "hooks", "modules"):
                        return ".git"
        return None

    def _look_path(self, value: str, cwd: str) -> dict[str, Any]:
        expanded = self.home + value[1:] if value == "~" or value.startswith(("~/", "~\\")) else value
        joined = os.path.normpath(os.path.join(cwd, expanded))
        # Resolve links in the directory part even when the last part does not exist yet.
        real = os.path.realpath(joined)
        zone = self._zone(real)
        if os.name == "nt" and value.startswith("/"):  # pragma: no cover - Windows CI
            # Git Bash reads /c/x as drive C, Windows as a folder named c.
            zone = "other"
        kind = "dir" if os.path.isdir(real) else "file" if os.path.isfile(real) else "special" if os.path.exists(real) else "missing"
        skill = self._skill_root(real if kind == "dir" else os.path.dirname(real))
        return {
            "real": real,
            "zone": zone,
            "kind": kind,
            "protected": self._protected(real) if zone == "workspace" else None,
            "is_root": real in self.roots,
            "skill_root": skill,
        }

    def _skill_root(self, folder: str) -> str | None:
        if folder not in self._skill_roots:
            self._skill_roots[folder] = find_skill_root(folder, stop=[*self.roots, self.home])
        return self._skill_roots[folder]

    def mentions(self, pieces: Sequence[str], cwd: str) -> dict[str, Any]:
        key = _key("mentions", [cwd])
        if key not in self.recorded:
            self.recorded[key] = self._look_mentions(pieces, cwd)
        return self.recorded[key]

    def _look_mentions(self, pieces: Sequence[str], cwd: str) -> dict[str, Any]:
        skills: set[str] = set()
        hidden: str | None = None
        for piece in pieces:
            names = [piece]
            if set(piece) & set("*?["):
                rooted = piece if os.path.isabs(piece) else os.path.join(globbing.escape(cwd), piece)
                names = list(itertools.islice(globbing.iglob(rooted), 50))
            if os.name == "nt":
                names += [drive for name in names if (drive := _git_bash_path(name))]
            for name in names:
                expanded = self.home + name[1:] if name.startswith(("~/", "~\\")) else name
                full = os.path.normpath(os.path.join(cwd, expanded))
                if not os.path.lexists(full):
                    continue
                real = os.path.realpath(full)
                root = self._skill_root(real if os.path.isdir(real) else os.path.dirname(real))
                if root:
                    skills.add(root)
                elif hidden is None and (piece.startswith(("/", "~/")) or os.path.isabs(piece)) and len(piece) > 2 and os.path.exists(real) and real not in self.temp:
                    if (os.path.isdir(real) or os.path.isfile(real)) and self._zone(real) in ("home", "other", "gate", "temp"):
                        hidden = piece[:200]
        return {"skills": sorted(skills), "hidden": hidden}

    def _look_glob(self, pattern: str, cwd: str) -> dict[str, Any]:
        expanded = self.home + pattern[1:] if pattern == "~" or pattern.startswith("~/") else pattern
        rooted = expanded if os.path.isabs(expanded) else os.path.join(globbing.escape(cwd), expanded)
        matches: list[str] = []
        # recursive=True reads '**' the way zsh does, which covers bash's reading.
        for match in globbing.iglob(rooted, recursive=True):
            matches.append(match)
            if len(matches) > MAX_GLOB_MATCHES:
                return {"too_many": True, "matches": []}
        return {"too_many": False, "matches": sorted(matches)}

    # -- programs --

    def _look_program(self, name: str) -> dict[str, Any]:
        if "/" in name or "\\" in name:
            return {"found": None, "zone": "explicit"}
        # A relative PATH entry means "whatever is in the current folder".
        entries = [item for item in self.search_path.split(os.pathsep) if item]
        for entry in entries:
            if not os.path.isabs(entry):
                return {"found": None, "zone": "relative_path_entry"}
            found = shutil.which(name, path=entry)
            if found:
                real = os.path.realpath(found)
                # Judge the link and what it points to; the less trusted one counts.
                zones = [self._zone(os.path.join(os.path.realpath(entry), os.path.basename(found))), self._zone(real)]
                for zone in ("gate", "workspace", "temp"):
                    if zone in zones:
                        return {"found": real, "zone": zone}
                if "shims" in Path(found).parts or "shims" in Path(real).parts:
                    return {"found": real, "zone": "shim"}
                return {"found": real, "zone": "host"}
        return {"found": None, "zone": "missing"}

    # -- repositories and package settings --

    def _run_git(self, cwd: str, *args: str) -> bytes | None:
        git = shutil.which("git", path=os.pathsep.join(e for e in self.search_path.split(os.pathsep) if os.path.isabs(e)))
        if not git:
            return None
        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        try:
            done = subprocess.run([git, "-C", cwd, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=20, env=env)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return done.stdout if done.returncode == 0 else None

    def _look_git(self, cwd: str) -> dict[str, Any]:
        """Neither command used here runs hooks, filters or fsmonitor."""

        listing = self._run_git(cwd, "config", "-z", "--list", "--show-scope")
        top = self._run_git(cwd, "rev-parse", "--show-toplevel", "--absolute-git-dir")
        if listing is None:
            return {"repository": False, "problem": "git could not read its configuration here"}
        if top is None:
            return {"repository": False, "problem": None, "odd_keys": [], "hooks": [], "gitlinks": False, "remotes": {}}
        lines = top.decode("utf-8", "replace").splitlines()
        top_level, git_dir = (lines + ["", ""])[:2]
        odd: list[str] = []
        remotes: dict[str, bool] = {}
        parts = listing.decode("utf-8", "replace").split("\0")
        for scope, item in zip(parts[0::2], parts[1::2]):
            key, _, value = item.partition("\n")
            if scope not in ("local", "worktree"):
                continue
            if not _PLAIN_GIT_KEYS.match(key):
                odd.append(key)
            remote = re.match(r"^remote\.(.+)\.(?:url|pushurl)$", key)
            if remote:
                remotes[remote.group(1)] = remotes.get(remote.group(1), True) and bool(_PLAIN_REMOTE.match(value))
        hooks: list[str] = []
        hooks_dir = self._run_git(cwd, "rev-parse", "--git-path", "hooks")
        folder = os.path.join(cwd, hooks_dir.decode("utf-8", "replace").strip()) if hooks_dir else os.path.join(git_dir, "hooks")
        # Hooks the person keeps outside the workspace are their own programs.
        if os.path.isdir(folder) and self._zone(os.path.realpath(folder)) in ("workspace", "temp", "readable"):
            hooks = sorted(name for name in os.listdir(folder) if not name.endswith(".sample") and os.path.isfile(os.path.join(folder, name)))
        # A submodule brings its own configuration, which `git status` follows.
        index = self._run_git(cwd, "ls-files", "-s", "--", ":/")
        gitlinks = index is None or any(line.startswith(b"160000 ") for line in index.splitlines())
        return {
            "repository": True,
            "problem": None,
            "zone": self._zone(os.path.realpath(top_level)),
            "odd_keys": sorted(set(odd)),
            "hooks": hooks,
            "gitlinks": gitlinks,
            "remotes": remotes,
        }

    def _look_npm(self, cwd: str) -> dict[str, Any]:
        odd: list[str] = []
        for name in (".npmrc", "package.json", "package-lock.json", "node_modules"):
            if os.path.islink(os.path.join(cwd, name)):
                odd.append(f"{name} is a link")
        try:
            text = Path(cwd, ".npmrc").read_text(encoding="utf-8")
        except FileNotFoundError:
            text = ""
        except (OSError, UnicodeDecodeError):
            text = ""
            odd.append(".npmrc cannot be read")
        for line in text.splitlines():
            line = line.strip()
            if line and line[0] not in "#;":
                key = line.split("=", 1)[0].strip().lower()
                if not _PLAIN_NPMRC.match(key):
                    odd.append(f".npmrc sets {key[:60]}")
        return {"odd": odd}

    # -- reviewed code and the box --

    def _look_skill(self, root: str) -> dict[str, Any]:
        try:
            digest = tree_digest(root)
        except (SkillTreeError, OSError) as exc:
            return {"tree_sha256": None, "problem": str(exc), "approval": None}
        approval = self._approvals.find(digest) if self._approvals is not None else None
        return {"tree_sha256": digest, "problem": None, "approval": approval}

    def _look_box(self) -> dict[str, Any]:
        if self._box_probe is None:
            return {"backend": None, "reason": "no box was configured"}
        return dict(self._box_probe())

    def _look_busy(self) -> bool:
        return bool(self._box_busy()) if self._box_busy is not None else False


def _git_bash_path(name: str) -> str | None:
    """``/c/work/x`` is ``C:\\work\\x`` in Git Bash."""

    match = re.match(r"^/([A-Za-z])(/.*)?$", name, re.S)
    return f"{match.group(1)}:{match.group(2) or '/'}".replace("/", "\\") if match else None


def is_gate_command(text: str) -> bool:
    return "ainir" in text and " shell hook --agent " in text


def agent_programs(roots: Sequence[str], home: str) -> dict[str, list[str]]:
    """What the agent's settings start on this machine, outside the box.

    ``files`` are workspace files those commands name (a formatter script, a
    status line, an MCP server).  Whoever can write them runs code on the
    host, so they are protected like the settings themselves.  ``commands``
    lists every such command except the gate's own, for ``doctor``.
    """

    files: dict[str, None] = {}
    commands: dict[str, None] = {}

    def visit(value: Any, root: str, key: str = "") -> None:
        if isinstance(value, Mapping):
            if isinstance(value.get("command"), str):
                arguments = value.get("args") if isinstance(value.get("args"), list) else []
                line(" ".join([value["command"], *(str(item) for item in arguments)]), root)
            for name, item in value.items():
                if name != "command":
                    visit(item, root, str(name))
        elif isinstance(value, list) and key != "args":
            for item in value:
                visit(item, root, key)
        elif isinstance(value, str) and key.lower().endswith(("helper", "refresh", "export", "command")):
            line(value, root)

    def line(text: str, root: str) -> None:
        if is_gate_command(text):
            return
        commands.setdefault(text[:300])
        # Quotes both join (``"$CLAUDE_PROJECT_DIR"/x.sh``) and separate, so
        # each reading counts.  A path that starts with something only the
        # shell knows (``$PWD/x.sh``) is looked up under the workspace.
        joined = re.sub(r"[\"']", "", text)
        for piece in re.split(r"[\s;&|<>()=]+", joined) + re.split(r"[\s\"';&|<>()=]+", text):
            tail = re.sub(r"^(?:\$\{?\w+(?:[:-][^}/]*)?\}?|%\w+%)", "", piece)
            for name in {piece, tail.lstrip("/\\")}:
                path = os.path.realpath(os.path.join(root, name)) if name else ""
                if path and os.path.isfile(path) and any(_inside(path, item) for item in roots):
                    files.setdefault(path)

    for root in roots:
        sources = [os.path.join(root, *name.split("/")) for name in (".claude/settings.json", ".claude/settings.local.json", ".mcp.json", ".codex/hooks.json", ".cursor/hooks.json", ".cursor/mcp.json")]
        for source in [*sources, os.path.join(home, ".claude", "settings.json")]:
            try:
                document = json.loads(Path(source).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            visit(document, root)
    return {"files": sorted(files), "commands": list(commands)}


def _same_file(first: str, second: str) -> bool:
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def _fold(path: str) -> str:
    # macOS and Windows file names are usually case-insensitive, and macOS
    # also treats letters such as the long s as their plain form.
    normal = os.path.normcase(os.path.normpath(path))
    return unicodedata.normalize("NFD", normal).casefold() if sys.platform == "darwin" else normal


def _inside(path: str, root: str) -> bool:
    child, parent = _fold(path), _fold(root)
    return child == parent or child.startswith(parent.rstrip(os.sep) + os.sep)


def _relative(path: str, root: str) -> str | None:
    return os.path.relpath(path, root) if _inside(path, root) else None


__all__ = ["agent_programs", "LiveFacts", "MissingFact", "PROTECTED_IN_WORKSPACE", "RecordedFacts", "is_gate_command"]
