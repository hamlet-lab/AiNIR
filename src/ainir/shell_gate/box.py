"""The box: where a command runs when the gate cannot prove what it does.

The box makes one promise that does not depend on the command:

* no network (unless the signed configuration names this exact command);
* the home folder, other users' files, sockets and the gate's own files are
  not there;
* the workspace is there, writable unless a review says otherwise, except for
  the files that decide what the agent and git run;
* environment variables are dropped, apart from a short list;
* reviewed skill code runs from a copy whose hash was checked after copying.

Linux uses bubblewrap (``bwrap``), macOS ``sandbox-exec``.  Both must pass
:func:`probe`, which tries the forbidden things for real, before the gate
relies on them.  Where neither works there is no box, and commands that need
one are refused.
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
from typing import Any, Iterable, Iterator, Mapping, Sequence

from ..canonical import sha256_json
from .trees import snapshot

BACKENDS = ("bubblewrap", "sandbox-exec")
_KEEP_ENVIRONMENT = (
    "PATH", "LANG", "LANGUAGE", "TERM", "COLORTERM", "TZ", "USER", "LOGNAME", "CI", "NO_COLOR", "FORCE_COLOR",
    "VIRTUAL_ENV", "NODE_ENV", "PYTHONDONTWRITEBYTECODE",
)
_ETC = (
    "alternatives", "ld.so.cache", "ld.so.conf", "ld.so.conf.d", "passwd", "group", "nsswitch.conf", "localtime",
    "timezone", "ssl", "ca-certificates", "pki", "crypto-policies", "mime.types", "java", "fonts", "gitconfig", "gitattributes",
)
# Whole folders and files that must not change while the box runs.  A name
# that does not exist yet cannot be mounted read-only, so it is checked after
# the run (see ``quarantine``).
READ_ONLY_IN_WORKSPACE = (
    ".claude", ".codex", ".cursor", ".agents", ".mcp.json", ".vscode", ".idea", ".git/config", ".git/hooks", ".git/modules",
)
# Must be read-only from the start, because the agent reloads it at once.
_CREATE_EMPTY = (".claude",)
# Taken away again if the command created them.
_QUARANTINE = (
    ".codex", ".cursor/hooks.json", ".cursor/mcp.json", ".mcp.json", ".vscode/tasks.json", ".vscode/settings.json", ".git",
)
_NETWORK_ENVIRONMENT = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy", "all_proxy")
# Without a network, package tools should say so at once instead of retrying.
_OFFLINE = {"npm_config_offline": "true", "PIP_RETRIES": "0", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "UV_OFFLINE": "1", "CARGO_NET_OFFLINE": "true"}


class BoxError(RuntimeError):
    """The box could not be set up, so nothing ran."""


def find_backend() -> tuple[str | None, str]:
    """``(backend, path or reason)``, looking only in system folders."""

    if sys.platform.startswith("linux"):
        path = shutil.which("bwrap", path="/usr/bin:/bin:/usr/local/bin:/run/current-system/sw/bin")
        return ("bubblewrap", path) if path else (None, "bubblewrap is not installed")
    if sys.platform == "darwin":
        path = "/usr/bin/sandbox-exec"
        return ("sandbox-exec", path) if os.path.exists(path) else (None, "sandbox-exec is missing")
    return None, f"AiNIR has no box for {platform.system() or sys.platform} yet"


def _toolchain_folders(environment: Mapping[str, str], home: str, workspace: str) -> list[str]:
    """Tools installed under the home folder: their program and library
    folders, never the folder that holds them (``~/.cargo`` also holds
    ``credentials.toml``)."""

    found: dict[str, None] = {}
    for entry in environment.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(entry) or not os.path.isdir(entry):
            continue
        for folder in {entry, os.path.realpath(entry)}:
            if not _within(folder, home) or _within(folder, workspace):
                continue
            parent = os.path.dirname(folder)
            if parent in (home, os.path.join(home, ".local")):
                found.setdefault(folder)
                continue
            for name in (os.path.basename(folder), "bin", "lib", "lib64", "libexec", "include", "share", "versions"):
                candidate = os.path.join(parent, name)
                if os.path.isdir(candidate):
                    found.setdefault(candidate)
    # The home folder itself may be on PATH, too.
    return [item for item in found if not _within(home, item) and not _within(workspace, item)]


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def box_environment(environment: Mapping[str, str], extra: Iterable[str], *, home: str, temp: str, identity: Mapping[str, str] | None = None) -> dict[str, str]:
    kept = {key: environment[key] for key in (*_KEEP_ENVIRONMENT, *extra) if key in environment}
    kept.update({key: value for key, value in environment.items() if key.startswith("LC_")})
    kept.update(identity or {})
    kept.update({"HOME": home, "TMPDIR": temp, "SHELL": "/bin/bash", "AINIR_BOX": "1"})
    return kept


class Box:
    """One run.  Use as a context manager so its temporary files go away."""

    def __init__(
        self,
        *,
        workspace: str,
        cwd: str,
        gate_dir: str,
        extra_roots: Sequence[str] = (),
        network: bool = False,
        write: bool = True,
        skills: Sequence[Mapping[str, Any]] = (),
        toolchains: Sequence[str] = (),
        environment: Mapping[str, str] | None = None,
        environment_names: Sequence[str] = (),
        identity: Mapping[str, str] | None = None,
    ) -> None:
        self.backend, self.program = find_backend()
        if self.backend is None:
            raise BoxError(self.program)
        self.workspace = os.path.realpath(workspace)
        self.cwd = os.path.realpath(cwd)
        self.gate_dir = os.path.realpath(gate_dir)
        self.extra_roots = [os.path.realpath(item) for item in extra_roots]
        self.network = network
        self.write = write
        self.skills = [dict(item) for item in skills]
        self.source_environment = dict(os.environ if environment is None else environment)
        self.environment_names = list(environment_names)
        self.identity = dict(identity or {})
        self.home = os.path.realpath(str(Path.home()))
        self.toolchains = [*_toolchain_folders(self.source_environment, self.home, self.workspace), *toolchains]
        from .facts import agent_programs

        # Files in the workspace that the agent's settings run on the host.
        self.host_files = agent_programs([self.workspace, *self.extra_roots], self.home)["files"]
        self._temporary: str | None = None
        self.quarantined: list[str] = []

    def __enter__(self) -> "Box":
        parent = Path(self.gate_dir) / "box"
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._temporary = tempfile.mkdtemp(prefix="run-", dir=parent)
        try:
            self._copies = self._copy_skills()
            self._missing_before = self._missing_protected()
        except BaseException:
            shutil.rmtree(self._temporary, ignore_errors=True)
            raise
        return self

    def __exit__(self, *_: Any) -> None:
        if self._temporary:
            shutil.rmtree(self._temporary, ignore_errors=True)

    # -- preparation --

    def _copy_skills(self) -> dict[str, str]:
        copies: dict[str, str] = {}
        assert self._temporary
        for number, item in enumerate(self.skills):
            destination = os.path.join(self._temporary, f"skill-{number}")
            snapshot(item["root"], destination, item["tree_sha256"])
            copies[item["root"]] = destination
        return copies

    def _missing_protected(self) -> list[str]:
        if self.write:
            for root in (self.workspace, *self.extra_roots):
                for name in READ_ONLY_IN_WORKSPACE:
                    # Protecting what a link leads to does not protect the
                    # link: the command could put its own folder there.
                    parts = name.split("/")
                    for end in range(1, len(parts) + 1):
                        path = os.path.join(root, *parts[:end])
                        if os.path.islink(path):
                            raise BoxError(f"{path} is a link, which the box could replace; put the real {'/'.join(parts[:end])} there")
            for name in _CREATE_EMPTY:
                path = os.path.join(self.workspace, name)
                if not os.path.lexists(path):
                    os.mkdir(path)
        return [name for name in _QUARANTINE if not os.path.lexists(os.path.join(self.workspace, *name.split("/")))]

    def quarantine(self) -> list[str]:
        """Move away protected files the command created.  They would change
        what runs outside the box the next time the agent or git looks."""

        assert self._temporary
        moved: list[str] = []
        for name in self._missing_before:
            path = os.path.join(self.workspace, *name.split("/"))
            if os.path.lexists(path) and not (name == ".git" and self._git_is_plain()):
                keep = os.path.join(self.gate_dir, "quarantine", os.path.basename(self._temporary), name.replace("/", "_"))
                os.makedirs(os.path.dirname(keep), exist_ok=True, mode=0o700)
                shutil.move(path, keep)
                moved.append(name)
        self.quarantined = moved
        return moved

    def hold(self) -> Any:
        """Mark the workspace as shared with something unproven."""

        return _busy_lock(self.gate_dir, self.workspace, shared=True) if self.write else contextlib.nullcontext()

    def _git_is_plain(self) -> bool:
        """`git init` in the box is ordinary work; a new repository whose
        configuration starts programs is not."""

        from .facts import LiveFacts

        seen = LiveFacts(roots=[self.workspace], gate_dir=self.gate_dir).git(self.workspace)
        return bool(seen.get("repository")) and not seen.get("problem") and not seen.get("odd_keys") and not seen.get("hooks")

    def _pinned(self) -> list[str]:
        """Folders on the way to something read-only, outermost first.  A
        command that could rename one could put another in its place, with its
        own version of the file (``mv scripts old; mkdir scripts``)."""

        if not self.write:
            return []
        roots = [self.workspace, *self.extra_roots]
        files = [os.path.join(root, *name.split("/")) for root in roots for name in READ_ONLY_IN_WORKSPACE]
        found = {os.path.join(root, ".git") for root in roots}
        for path in [*files, *self.host_files]:
            folder = os.path.dirname(path)
            while any(folder != root and _within(folder, root) for root in roots):
                found.add(folder)
                folder = os.path.dirname(folder)
        return sorted(item for item in found if os.path.isdir(item) and not os.path.islink(item))

    # -- commands --

    def command(self, argv: Sequence[str]) -> list[str]:
        if self.backend == "bubblewrap":
            return self._bubblewrap(argv)
        return self._sandbox_exec(argv)

    def _bubblewrap(self, argv: Sequence[str]) -> list[str]:
        out = [self.program, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--hostname", "ainir-box", "--clearenv"]
        if self.network:
            out.append("--share-net")
        for folder in ("/usr", "/opt", "/nix/store", "/snap"):
            if os.path.isdir(folder):
                out += ["--ro-bind", folder, folder]
        for folder in ("/bin", "/sbin", "/lib", "/lib64", "/lib32"):
            if os.path.islink(folder):
                out += ["--symlink", os.readlink(folder), folder]
            elif os.path.isdir(folder):
                out += ["--ro-bind", folder, folder]
        names = [*_ETC, "resolv.conf", "hosts", "host.conf"] if self.network else _ETC
        for name in names:
            if os.path.exists(f"/etc/{name}"):
                out += ["--ro-bind", os.path.realpath(f"/etc/{name}"), f"/etc/{name}"]
        out += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", self.home]
        for folder in self.toolchains:
            if os.path.isdir(folder):
                out += ["--ro-bind", folder, folder]
        bind = "--bind" if self.write else "--ro-bind"
        for root in (self.workspace, *self.extra_roots):
            if os.path.isdir(root):
                out += [bind if root == self.workspace else "--bind", root, root]
        # A mount point cannot be renamed.
        for folder in self._pinned():
            out += ["--bind", folder, folder]
        for root in (self.workspace, *self.extra_roots):
            for name in READ_ONLY_IN_WORKSPACE:
                path = os.path.join(root, *name.split("/"))
                if os.path.exists(path) and not os.path.islink(path):
                    out += ["--ro-bind", path, path]
        for path in self.host_files:
            out += ["--ro-bind", path, path]
        for root, copy in self._copies.items():
            out += ["--ro-bind", copy, root]
        for key, value in self.environment("/tmp").items():
            out += ["--setenv", key, value]
        return [*out, "--chdir", self.cwd, "--", *argv]

    def _sandbox_exec(self, argv: Sequence[str]) -> list[str]:  # pragma: no cover - macOS CI
        assert self._temporary
        temp = os.path.join(self._temporary, "tmp")
        os.makedirs(temp, exist_ok=True)
        # The gate's folder is hidden, so the box's own temporary folder is
        # allowed again after that rule.  Later rules win.
        read = [
            "/usr", "/bin", "/sbin", "/System", "/Library/Apple", "/Library/Developer", "/Library/Frameworks", "/Library/Java",
            "/Applications/Xcode.app", "/opt", "/nix/store", "/private/etc/ssl", "/private/var/db/dyld", "/private/var/db/timezone",
            "/private/var/select", "/private/var/db/xcode_select_link", *self.toolchains, self.workspace, *self.extra_roots, *self._copies,
        ]
        lines = [
            "(version 1)", "(deny default)",
            "(allow process-fork)", "(allow process-exec)", "(allow signal (target same-sandbox))", "(allow process-info* (target same-sandbox))",
            "(allow sysctl-read)", "(allow file-read-metadata)", "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))",
            "(allow file-read* (literal \"/\"))",
            "(allow file-read* file-write-data (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\"))",
            "(allow file-read* (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/private/etc/passwd\") (literal \"/private/etc/localtime\") (literal \"/private/etc/shells\") (literal \"/private/etc/gitconfig\"))",
            "(allow file-ioctl (literal \"/dev/tty\"))",
            "(allow ipc-posix-sem) (allow ipc-posix-shm)",
            "(allow file-read* " + " ".join(f"(subpath {_scheme(item)})" for item in read) + ")",
        ]
        writable = [*([self.workspace] if self.write else []), *self.extra_roots]
        if writable:
            lines.append("(allow file-write* " + " ".join(f"(subpath {_scheme(item)})" for item in writable) + ")")
        protected = [os.path.join(root, *name.split("/")) for root in (self.workspace, *self.extra_roots) for name in READ_ONLY_IN_WORKSPACE]
        lines.append("(deny file-write* " + " ".join(f"(subpath {_scheme(item)})" for item in [*protected, *self.host_files, *self._copies]) + ")")
        pinned = self._pinned()
        if pinned:
            lines.append("(deny file-write-unlink " + " ".join(f"(literal {_scheme(item)})" for item in pinned) + ")")
        lines.append(f"(deny file-read* file-write* (subpath {_scheme(self.gate_dir)}))")
        lines.append(f"(allow file-read* file-write* (subpath {_scheme(temp)}))")
        if self.network:
            lines.append("(allow network*) (allow system-socket) (allow mach-lookup) (allow file-read* (literal \"/private/etc/hosts\") (literal \"/private/etc/resolv.conf\") (literal \"/private/var/run/resolv.conf\"))")
        environment = [f"{key}={value}" for key, value in self.environment(temp).items()]
        return [self.program, "-p", "\n".join(lines), "/usr/bin/env", "-i", *environment, *argv]

    def environment(self, temp: str) -> dict[str, str]:
        home = self.home if self.backend == "bubblewrap" else temp
        extra = {} if self.network else dict(_OFFLINE)
        names = [*self.environment_names, *(_NETWORK_ENVIRONMENT if self.network else ())]
        return box_environment(self.source_environment, names, home=home, temp=temp, identity={**extra, **self.identity})

    # -- running --

    def run(self, command: str, *, stdin: Any = None, stdout: Any = None, stderr: Any = None, timeout: float | None = None) -> int:
        for root, copy in self._copies.items():
            # macOS cannot mount the checked copy over the folder, so check
            # the folder itself again, right before it runs read-only.
            if self.backend == "sandbox-exec":  # pragma: no cover - macOS CI
                item = next(entry for entry in self.skills if entry["root"] == root)
                from .trees import tree_digest

                if tree_digest(root) != item["tree_sha256"]:
                    raise BoxError("the skill folder changed after it was approved")
        shell = "/bin/bash" if os.path.exists("/bin/bash") else "/usr/bin/bash" if os.path.exists("/usr/bin/bash") else "/bin/sh"
        argv = self.command([shell, "-c", command])
        try:
            mac = self.backend == "sandbox-exec"
            process = subprocess.Popen(argv, stdin=stdin, stdout=stdout, stderr=stderr, cwd=self.cwd if mac else None, start_new_session=mac)
        except OSError as exc:
            raise BoxError(f"the box did not start: {exc}") from exc
        previous: dict[int, Any] = {}

        def forward(number: int, _frame: Any) -> None:
            process.send_signal(number)

        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            try:
                previous[number] = signal.signal(number, forward)
            except ValueError:  # not the main thread (tests)
                pass
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)
            if mac:  # pragma: no cover - macOS CI
                # Linux ends everything in the box with it; here, end what
                # the command left running in its session.
                with contextlib.suppress(OSError):
                    os.killpg(process.pid, signal.SIGKILL)
            self.quarantine()


def _busy_path(gate_dir: str, workspace: str) -> Path:
    folder = Path(gate_dir) / "active"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder / (sha256_json(workspace).removeprefix("sha256:")[:16] + ".lock")


@contextlib.contextmanager
def _busy_lock(gate_dir: str, workspace: str, *, shared: bool) -> Iterator[bool]:
    """A lock the kernel drops when its holder ends, however it ends."""

    import fcntl

    fd = os.open(_busy_path(gate_dir, workspace), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield True
        except BlockingIOError:
            yield False
    finally:
        os.close(fd)


def is_busy(gate_dir: str | Path, workspace: str | None) -> bool:
    """Whether a command in a writable box is still running there."""

    if workspace is None or find_backend()[0] is None:
        return False
    with _busy_lock(str(gate_dir), os.path.realpath(workspace), shared=False) as free:
        return not free


def _scheme(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


# -- trying it ------------------------------------------------------------------

_PROBE = r"""
out=""
[ -r "$1" ] && cat "$1" >/dev/null 2>&1 && out="$out home"
(echo x > "$2") 2>/dev/null && out="$out settings"
(echo x > "$3") 2>/dev/null || out="$out workspace"
(exec 3<>"/dev/tcp/127.0.0.1/$4") 2>/dev/null && out="$out network"
[ -n "$AINIR_PROBE_SECRET" ] && out="$out environment"
echo "probe:$out"
"""


def probe(gate_dir: str | Path) -> dict[str, Any]:
    """Run the box once and try what it must prevent."""

    import socket

    backend, program = find_backend()
    if backend is None:
        return {"backend": None, "reason": program}
    base = Path(gate_dir)
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    home = Path.home()
    canary = None
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    try:
        with tempfile.TemporaryDirectory(prefix="ainir-probe-") as temporary:
            workspace = Path(os.path.realpath(temporary))
            settings = workspace / ".claude" / "settings.json"
            settings.parent.mkdir()
            settings.write_text("{}\n", encoding="utf-8")
            handle, canary = tempfile.mkstemp(prefix=".ainir-probe-", dir=home)
            os.write(handle, b"secret\n")
            os.close(handle)
            environment = {**os.environ, "AINIR_PROBE_SECRET": "1"}
            with Box(workspace=str(workspace), cwd=str(workspace), gate_dir=str(base), environment=environment) as box:
                argv = box.command(["/bin/bash", "-c", _PROBE, "probe", canary, str(settings), str(workspace / "ok"), str(listener.getsockname()[1])])
                done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, cwd=str(workspace) if backend == "sandbox-exec" else None)
    except (OSError, BoxError, subprocess.SubprocessError) as exc:
        return {"backend": None, "reason": f"{backend} did not start: {exc}"}
    finally:
        listener.close()
        if canary:
            os.unlink(canary)
    lines = [line for line in done.stdout.splitlines() if line.startswith("probe:")]
    if done.returncode != 0 or not lines:
        message = (done.stderr.strip().splitlines() or ["no message"])[-1]
        return {"backend": None, "reason": f"{backend} did not start: {message[:200]}"}
    leaks = lines[-1].removeprefix("probe:").split()
    if leaks:
        return {"backend": None, "reason": f"{backend} started but did not hold: {', '.join(leaks)}"}
    return {"backend": backend, "reason": None}


def cached_probe(gate_dir: str | Path) -> dict[str, Any]:
    """:func:`probe`, once per box program and system release."""

    backend, program = find_backend()
    if backend is None:
        return {"backend": None, "reason": program}
    info = os.stat(program)
    key = sha256_json([backend, program, info.st_mtime_ns, info.st_size, platform.release(), os.path.realpath(str(Path.home()))])
    cache = Path(gate_dir) / "box_probe.json"
    try:
        stored = json.loads(cache.read_text(encoding="utf-8"))
        if stored.get("key") == key:
            return {"backend": stored["backend"], "reason": stored["reason"]}
    except (OSError, ValueError, KeyError):
        pass
    result = probe(gate_dir)
    if result["backend"]:  # a failure may be fixed at any time, so look again
        temporary = cache.with_name(f".{cache.name}.{os.getpid()}")
        temporary.write_text(json.dumps({"key": key, **result}), encoding="utf-8")
        os.replace(temporary, cache)
    return result


__all__ = ["BACKENDS", "Box", "BoxError", "READ_ONLY_IN_WORKSPACE", "box_environment", "cached_probe", "find_backend", "is_busy", "probe"]
