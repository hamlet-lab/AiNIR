"""Read a shell command strictly enough to prove what it runs.

This is not a shell.  It reads the plain part of the language (words, quotes,
pipes, ``&&``/``||``/``;``, ordinary redirects, quoted here-documents and
``"$(...)"`` around commands that are themselves plain) and gives up, with
:class:`Unproven`, on everything else: variables, loops, functions, process
substitution, backticks, brace expansion.

Giving up is safe.  A command the gate cannot read is never let through on a
guess; it runs in the box or not at all (see ``assess``).  So the parser only
has to be right about the commands it *does* accept, and it accepts little.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Union

MAX_COMMAND_CHARS = 200_000
MAX_NESTING = 8

_RESERVED = frozenset({
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "select",
    "function", "time", "coproc", "in", "!", "[[", "]]", "{", "}",
    # zsh (the default shell on macOS) reads these before a command name.
    "repeat", "foreach", "end", "nocorrect", "noglob", "exec", "command", "builtin", "-",
})
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=")
_METACHARACTERS = " \t\n;&|<>()"


class Unproven(Exception):
    """The gate cannot say what this command does from its text."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        # Set where a contract knows the program needs the network, which the
        # box does not give to something unproven.
        self.needs_network = False


@dataclass(frozen=True)
class Word:
    """One argument.  ``text`` is its value, except where ``dynamic``."""

    text: str
    glob: bool = False        # has an unquoted * ? [ that the shell would expand
    tilde: bool = False       # starts with an unquoted ~ or ~/
    dynamic: bool = False     # contains "$(...)": the value is only known when it runs


@dataclass(frozen=True)
class Redirect:
    fd: int
    op: str                   # one of < > >> <<< << >&
    target: Word


@dataclass(frozen=True)
class Step:
    """One simple command and how it is joined to the one before it."""

    words: tuple[Word, ...]
    redirects: tuple[Redirect, ...]
    connector: str            # "" (first), "&&", "||", ";" or "|"
    nested: tuple["Script", ...] = ()

    @property
    def argv(self) -> list[str]:
        return [word.text for word in self.words]


@dataclass(frozen=True)
class Script:
    steps: tuple[Step, ...]


@dataclass
class _Pending:
    delimiter: str
    quoted: bool
    strip_tabs: bool
    slot: list[Word] = field(default_factory=list)


class _BashReader:
    def __init__(self, text: str, depth: int = 0) -> None:
        if len(text) > MAX_COMMAND_CHARS:
            raise Unproven("parse.too_long", f"the command is longer than {MAX_COMMAND_CHARS} characters")
        if depth > MAX_NESTING:
            raise Unproven("parse.nesting", "command substitutions are nested too deeply")
        for char in text:
            if char in "\n\t":
                continue
            if ord(char) < 32 or ord(char) == 127 or (ord(char) > 127 and char.isspace()):
                raise Unproven("parse.control_character", f"the command contains the character U+{ord(char):04X}")
        self.text = text
        self.pos = 0
        self.depth = depth
        self.heredocs: list[_Pending] = []

    # -- characters --

    def peek(self, offset: int = 0) -> str:
        index = self.pos + offset
        return self.text[index] if index < len(self.text) else ""

    def skip_blanks(self) -> None:
        while True:
            char = self.peek()
            if char in (" ", "\t") and char:
                self.pos += 1
            elif char == "\\" and self.peek(1) == "\n":
                self.pos += 2
            elif char == "#":
                while self.peek() not in ("", "\n"):
                    self.pos += 1
            else:
                return

    # -- grammar --

    def script(self, until: str = "") -> Script:
        """Steps up to the end of the text, or up to an unquoted ``until``."""

        steps: list[Step] = []
        connector = ""
        while True:
            self.skip_blanks()
            char = self.peek()
            if char == "\n":
                self.newline()
                if steps and connector == "":
                    connector = ";"
                continue
            if char == "" or (until and char == until):
                if connector in ("&&", "||", "|"):
                    raise Unproven("parse.syntax", f"nothing follows '{connector}'")
                if self.heredocs:
                    raise Unproven("parse.heredoc", "a here-document is not closed")
                if char == until and until:
                    self.pos += 1
                elif until:
                    raise Unproven("parse.syntax", "a '$(' is not closed")
                return Script(tuple(steps))
            steps.append(self.step(connector if steps else ""))
            connector = self.connector(until)

    def connector(self, until: str) -> str:
        self.skip_blanks()
        two = self.peek() + self.peek(1)
        if two in ("&&", "||"):
            self.pos += 2
            return two
        if two == "|&":
            raise Unproven("parse.operator", "it uses '|&'")
        char = self.peek()
        if char == "|":
            self.pos += 1
            return "|"
        if char == ";":
            if self.peek(1) in (";", "&"):
                raise Unproven("parse.operator", "it uses a case separator")
            self.pos += 1
            return ";"
        if char == "&":
            raise Unproven("parse.background", "it starts a background job with '&'")
        if char in ("", "\n") or (until and char == until):
            return ""
        raise Unproven("parse.syntax", f"unexpected {char!r}")

    def newline(self) -> None:
        self.pos += 1
        for pending in self.heredocs:
            lines: list[str] = []
            while True:
                if self.pos >= len(self.text):
                    raise Unproven("parse.heredoc", f"here-document '{pending.delimiter}' is not closed")
                end = self.text.find("\n", self.pos)
                end = len(self.text) if end < 0 else end
                line = self.text[self.pos:end]
                self.pos = min(end + 1, len(self.text))
                if pending.strip_tabs:
                    line = line.lstrip("\t")
                if line == pending.delimiter:
                    break
                lines.append(line)
            body = "".join(line + "\n" for line in lines)
            if not pending.quoted and re.search(r"[$`\\]", body):
                raise Unproven("parse.heredoc", "an unquoted here-document expands variables or commands")
            pending.slot.append(Word(body))
        self.heredocs = []

    def step(self, connector: str) -> Step:
        words: list[Word] = []
        redirects: list[tuple[int, str, list[Word]]] = []
        nested: list[Script] = []
        while True:
            self.skip_blanks()
            char = self.peek()
            if char in ("", "\n", ";", "|") or char == ")":
                break
            if char == "&" and self.peek(1) != ">":
                break
            if char == "(":
                raise Unproven("parse.subshell", "it uses a subshell or a function definition")
            digits = re.match(r"[0-9]+(?=[<>])", self.text[self.pos:self.pos + 8])
            if digits or char in "<>" or (char == "&" and self.peek(1) == ">"):
                fd = None
                if digits:
                    self.pos += len(digits.group(0))
                    fd = int(digits.group(0))
                redirects.append(self.redirect(fd, nested))
                continue
            if redirects and not words:
                raise Unproven("parse.redirect_first", "a redirect comes before the command name")
            quoted_start = char in "'\"\\"
            word = self.word(nested)
            if not words:
                if _ASSIGNMENT.match(word.text) and not quoted_start:
                    raise Unproven("parse.assignment", "it sets a variable")
                if word.text in _RESERVED or word.dynamic or word.glob or word.tilde:
                    raise Unproven("parse.keyword", f"it uses {word.text!r} where a command name belongs" if not word.dynamic else "the command name is computed")
            words.append(word)
        if not words:
            raise Unproven("parse.syntax", "a command is empty")
        # Here-document bodies are filled in when their lines are reached,
        # so keep the list the reader will append to.
        built = tuple(_LazyRedirect(fd, op, slot) for fd, op, slot in redirects)
        return _LazyStep(tuple(words), built, connector, tuple(nested))  # type: ignore[return-value]

    def redirect(self, fd: int | None, nested: list[Script]) -> tuple[int, str, list[Word]]:
        rest = self.text[self.pos:self.pos + 3]
        if rest.startswith("&>"):
            self.pos += 2
            op = ">"
            if self.peek() == ">":
                self.pos += 1
                op = ">>"
            return -1, op, [self.target(nested)]
        if rest.startswith("<<<"):
            self.pos += 3
            return 0 if fd is None else fd, "<<<", [self.target(nested, path=False)]
        if rest.startswith("<<"):
            self.pos += 2
            strip = self.peek() == "-"
            if strip:
                self.pos += 1
            self.skip_blanks()
            start = self.pos
            word = self.word(nested)
            raw = self.text[start:self.pos]
            if word.dynamic or word.glob or word.tilde or not word.text or "\n" in word.text:
                raise Unproven("parse.heredoc", "the here-document delimiter is not a plain word")
            pending = _Pending(word.text, quoted=any(mark in raw for mark in "'\"\\"), strip_tabs=strip)
            self.heredocs.append(pending)
            return 0 if fd is None else fd, "<<", pending.slot
        if rest.startswith("<(") or rest.startswith(">("):
            raise Unproven("parse.process_substitution", "it uses process substitution")
        if rest.startswith("<>"):
            raise Unproven("parse.redirect", "it opens a file for reading and writing with '<>'")
        if rest.startswith("<&") or rest.startswith(">&"):
            out = rest[0] == ">"
            self.pos += 2
            self.skip_blanks()
            word = self.word(nested)
            if word.dynamic or not re.fullmatch(r"[0-9]|-", word.text):
                raise Unproven("parse.redirect", "it duplicates a file descriptor in a way the gate does not read")
            return (1 if out else 0) if fd is None else fd, ">&", [word]
        if rest[0] == "<":
            self.pos += 1
            if self.peek().isdigit():
                raise Unproven("parse.redirect", "zsh would read '<' and a number as a pattern")
            return 0 if fd is None else fd, "<", [self.target(nested)]
        self.pos += 1
        op = ">"
        if self.peek() == ">":
            self.pos += 1
            op = ">>"
        elif self.peek() == "|":
            self.pos += 1
        if self.peek() in ("&", "(", "!"):
            raise Unproven("parse.redirect", "it uses a redirect the gate does not read")
        return 1 if fd is None else fd, op, [self.target(nested)]

    def target(self, nested: list[Script], *, path: bool = True) -> Word:
        self.skip_blanks()
        if self.peek() in ("", "\n", ";", "&", "|", "<", ">", "(", ")"):
            raise Unproven("parse.redirect", "a redirect has no target")
        word = self.word(nested)
        if path and (word.dynamic or word.glob):
            raise Unproven("parse.redirect", "a redirect target is computed")
        return word

    def word(self, nested: list[Script]) -> Word:
        out: list[str] = []
        literal: list[str] = []
        glob = tilde = dynamic = False
        started = False
        while True:
            char = self.peek()
            if char == "" or char in _METACHARACTERS:
                break
            if char == "\\":
                following = self.peek(1)
                if following == "\n":
                    self.pos += 2
                    continue
                if following == "":
                    raise Unproven("parse.syntax", "the command ends in a backslash")
                out.append(following)
                literal.append(following)
                self.pos += 2
            elif char == "'":
                end = self.text.find("'", self.pos + 1)
                if end < 0:
                    raise Unproven("parse.syntax", "a single quote is not closed")
                out.append(self.text[self.pos + 1:end])
                literal.append(out[-1])
                self.pos = end + 1
            elif char == '"':
                before = len(out)
                dynamic = self.double_quoted(out, nested) or dynamic
                literal.extend(out[before:])
            elif char == "$":
                raise Unproven("parse.expansion", "it expands a variable or a command")
            elif char == "`":
                raise Unproven("parse.expansion", "it uses backticks")
            elif char in "{}":
                raise Unproven("parse.brace", "it uses braces the shell may expand")
            elif char in "*?[":
                glob = True
                out.append(char)
                self.pos += 1
            elif char in "~=" and started and not any(out):
                raise Unproven("parse.empty_quotes", f"zsh would expand a '{char}' that follows only empty quotes")
            elif char == "~" and not started:
                if self.peek(1) not in ("", "/", " ", "\t", "\n", ";", "&", "|", ">", "<", ")"):
                    raise Unproven("parse.tilde", "it names another user's home folder")
                tilde = True
                out.append(char)
                self.pos += 1
            elif char == "~" and out and out[-1][-1:] in ("=", ":"):
                raise Unproven("parse.tilde", "it has a '~' the shell may expand inside a word")
            elif char == "=" and not started:
                raise Unproven("parse.zsh_equals", "zsh would expand a word that starts with '='")
            else:
                out.append(char)
                self.pos += 1
            started = True
        if glob and (dynamic or re.search(r"[*?\[\]\\]", "".join(literal))):
            raise Unproven("parse.glob", "it mixes a quoted and an unquoted wildcard")
        return Word("".join(out), glob=glob, tilde=tilde, dynamic=dynamic)

    def double_quoted(self, out: list[str], nested: list[Script]) -> bool:
        dynamic = False
        self.pos += 1
        while True:
            char = self.peek()
            if char == "":
                raise Unproven("parse.syntax", "a double quote is not closed")
            if char == '"':
                self.pos += 1
                return dynamic
            if char == "\\":
                following = self.peek(1)
                if following == "\n":
                    self.pos += 2
                elif following and following in '$`"\\':
                    out.append(following)
                    self.pos += 2
                else:
                    out.append(char)
                    self.pos += 1
            elif char == "`":
                raise Unproven("parse.expansion", "it uses backticks")
            elif char == "$":
                if self.peek(1) == "(" and self.peek(2) != "(":
                    inner = _BashReader(self.text, self.depth + 1)
                    inner.pos = self.pos + 2
                    script = _settle(inner.script(until=")"))
                    if not script.steps:
                        raise Unproven("parse.syntax", "an empty command substitution")
                    nested.append(script)
                    self.pos = inner.pos
                    dynamic = True
                elif self.peek(1) in ("", '"', " ", "\n", "\t", ".", ",", "/", ")", "%"):
                    out.append(char)
                    self.pos += 1
                else:
                    raise Unproven("parse.expansion", "it expands a variable")
            else:
                out.append(char)
                self.pos += 1


@dataclass(frozen=True)
class _LazyRedirect:
    fd: int
    op: str
    slot: list[Word]


@dataclass(frozen=True)
class _LazyStep:
    words: tuple[Word, ...]
    redirects: tuple[_LazyRedirect, ...]
    connector: str
    nested: tuple[Script, ...]


def _settle(script: Script) -> Script:
    steps: list[Step] = []
    for step in script.steps:
        redirects = []
        for item in step.redirects:
            assert isinstance(item, _LazyRedirect)
            if len(item.slot) != 1:
                raise Unproven("parse.heredoc", "a here-document is not closed")
            redirects.append(Redirect(item.fd, item.op, item.slot[0]))
        steps.append(Step(step.words, tuple(redirects), step.connector, step.nested))
    return Script(tuple(steps))


def parse_bash(text: str) -> Script:
    """Parse, or raise :class:`Unproven`."""

    script = _settle(_BashReader(text).script())
    if not script.steps:
        raise Unproven("parse.empty", "the command is empty")
    return script


# -- PowerShell ---------------------------------------------------------------

_PS_BARE = re.compile(r"[A-Za-z0-9_./:\\+~=%*?-]+")


def parse_powershell(text: str) -> Script:
    """The plain part of PowerShell: words, quotes, ``;``, ``&&``, ``||``, ``|``
    and output sent to ``$null`` or merged with ``2>&1``."""

    if len(text) > MAX_COMMAND_CHARS:
        raise Unproven("parse.too_long", f"the command is longer than {MAX_COMMAND_CHARS} characters")
    steps: list[Step] = []
    words: list[Word] = []
    redirects: list[Redirect] = []
    connector = ""
    pos = 0
    text = text.replace("\r\n", "\n")

    def close(next_connector: str) -> None:
        nonlocal words, redirects, connector
        if words:
            steps.append(Step(tuple(words), tuple(redirects), connector if steps else ""))
            words, redirects = [], []
            connector = next_connector
        elif next_connector not in (";", ""):
            raise Unproven("parse.syntax", f"nothing comes before '{next_connector}'")

    while pos < len(text):
        char = text[pos]
        if char in " \t":
            pos += 1
            continue
        match = re.match(r"(?:2>&1|[12*]?>\s*\$null)(?=$|[\s;|)])", text[pos:], re.I)
        if match and words:
            merged = match.group(0) == "2>&1"
            fd = 2 if match.group(0).startswith("2") else 1
            redirects.append(Redirect(fd, ">&" if merged else ">", Word("1" if merged else "/dev/null")))
            pos += len(match.group(0))
            continue
        two = text[pos:pos + 2]
        if two in ("&&", "||"):
            close(two)
            pos += 2
            continue
        if char in ";\n|":
            close("|" if char == "|" else ";")
            pos += 1
            continue
        # A word is one quoted string or one bare word.  PowerShell splits or
        # expands mixtures in ways that are easy to get wrong.
        if char in "'\"":
            end = text.find(char, pos + 1)
            body = text[pos + 1:end] if end > 0 else ""
            if end < 0 or text[end + 1:end + 2] not in ("", " ", "\t", "\n", ";", "|") or (char == '"' and re.search(r"[$`]", body)):
                raise Unproven("parse.expansion", "it has a quoted string the gate does not read")
            if not words:
                raise Unproven("parse.expression", "a quoted string stands where a command name belongs")
            words.append(Word(body))
            pos = end + 1
            continue
        match = _PS_BARE.match(text, pos)
        if not match or text[match.end():match.end() + 1] not in ("", " ", "\t", "\n", ";", "|"):
            raise Unproven("parse.expression", "it uses characters PowerShell may evaluate")
        bare = match.group(0)
        if bare.startswith("--%"):
            raise Unproven("parse.expression", "it uses the stop-parsing token")
        words.append(Word(bare, glob=bool(set(bare) & set("*?")), tilde=bare.startswith("~")))
        pos = match.end()
    close("")
    if not steps:
        raise Unproven("parse.empty", "the command is empty")
    if connector in ("&&", "||", "|"):
        raise Unproven("parse.syntax", f"nothing follows '{connector}'")
    if steps[0].words[0].text.lower() in _PS_KEYWORDS or any(s.words[0].text.lower() in _PS_KEYWORDS or s.words[0].glob or s.words[0].tilde for s in steps):
        raise Unproven("parse.keyword", "it uses a PowerShell statement")
    return Script(tuple(steps))


_PS_KEYWORDS = frozenset({
    "if", "for", "foreach", "while", "do", "switch", "function", "filter", "param", "begin", "process", "end",
    "try", "catch", "trap", "throw", "class", "using", "return", "exit", "data", "workflow", "configuration", ".",
})


def parse_command(text: str, dialect: str) -> Script:
    if dialect == "bash":
        return parse_bash(text)
    if dialect == "powershell":
        return parse_powershell(text)
    raise Unproven("parse.dialect", f"the gate does not read {dialect!r}")


def fragments(text: str) -> list[str]:
    """Every path-like piece of a command, readable or not.

    Used only to *name* a skill script in a command the gate cannot prove, so
    that the refusal can say which one it is.  Nothing is allowed because a
    fragment was not found here; the box is what holds then.
    """

    pieces = re.split(r"[\s;&|<>()`$\"'={},]+", text)
    pieces = [piece for piece in pieces if piece not in (".", "..", "/", "*")]
    seen: dict[str, None] = {}
    for piece in pieces:
        piece = piece.replace("\\ ", " ").strip("\\")
        if piece and len(piece) < 4096:
            seen.setdefault(piece)
    return list(seen)[:2000]


Node = Union[Script, Step, Word, Redirect]

__all__ = ["Redirect", "Script", "Step", "Unproven", "Word", "fragments", "parse_bash", "parse_command", "parse_powershell"]
