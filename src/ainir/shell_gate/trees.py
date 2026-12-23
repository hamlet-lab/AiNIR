"""The unit a person reviews: a whole skill folder, by content.

A malicious skill's entry script is usually short and harmless to read; what
it loads from the folder beside it is not.  So a review covers every file in
the skill's folder, and any change to any of them ends it.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import stat
from typing import Any, Iterable

from ..canonical import sha256_json

SKILL_MARKER = "skill.md"
MAX_FILES = 5000
MAX_BYTES = 200 * 1024 * 1024


class SkillTreeError(ValueError):
    """The folder cannot be reviewed as one unit."""


def find_skill_root(directory: str, *, stop: Iterable[str]) -> str | None:
    """The outermost folder at or above ``directory`` that holds a SKILL.md.

    Outermost, so a skill cannot hide a second one inside itself and have
    only that part reviewed.  A folder in ``stop`` (a workspace root, the
    home folder) ends the search: a project that has a SKILL.md at its root
    is a project.
    """

    stops = {os.path.normcase(os.path.normpath(item)) for item in stop}
    current = os.path.normpath(directory)
    found: str | None = None
    while True:
        if os.path.normcase(current) in stops:
            return found
        try:
            if any(entry.lower() == SKILL_MARKER for entry in os.listdir(current)):
                found = current
        except OSError:
            pass
        parent = os.path.dirname(current)
        if parent == current:
            return found
        current = parent


def list_tree(root: str) -> list[dict[str, Any]]:
    """Every file under ``root``.  Links and special files are refused."""

    base = Path(root)
    files: list[dict[str, Any]] = []
    total = 0
    for folder, names, filenames in os.walk(base):
        names.sort()
        for name in names:
            if os.path.islink(os.path.join(folder, name)):
                raise SkillTreeError(f"the folder contains a link: {os.path.relpath(os.path.join(folder, name), base)}")
        for name in sorted(filenames):
            path = os.path.join(folder, name)
            relative = os.path.relpath(path, base).replace(os.sep, "/")
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode):
                raise SkillTreeError(f"the folder contains a link or special file: {relative}")
            total += info.st_size
            if len(files) >= MAX_FILES or total > MAX_BYTES:
                raise SkillTreeError(f"the folder is larger than {MAX_FILES} files or {MAX_BYTES // (1024 * 1024)} MiB")
            digest = hashlib.sha256()
            with open(path, "rb") as handle:
                for block in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(block)
            files.append({"path": relative, "sha256": "sha256:" + digest.hexdigest(), "bytes": info.st_size})
    if not files:
        raise SkillTreeError("the folder is empty")
    return files


def digest_of(files: Iterable[dict[str, Any]]) -> str:
    return sha256_json({item["path"]: item["sha256"] for item in files})


def tree_digest(root: str) -> str:
    return digest_of(list_tree(root))


def snapshot(root: str, destination: str, expected: str) -> None:
    """Copy ``root`` and check the *copy*, so later changes to the original
    cannot reach what runs."""

    list_tree(root)  # refuse links before copying anything
    shutil.copytree(root, destination, symlinks=True)
    actual = tree_digest(destination)
    if actual != expected:
        raise SkillTreeError(f"the folder changed after it was approved ({actual} is not {expected})")


__all__ = ["SkillTreeError", "digest_of", "find_skill_root", "list_tree", "snapshot", "tree_digest"]
