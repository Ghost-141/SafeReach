"""Text-level edits to hosts.yaml that keep everything they do not touch.

hosts.yaml is hand-edited: it carries comments, a chosen order, and per-host settings
that only the operator knows the reason for. A YAML round-trip would discard all of
that, so every writer here splices host blocks as text, the way `rename` and `unenroll`
already do. A *host block* runs from its two-space-indented key line to the next line
that is not indented deeper (the next host, a top-level key, or the end of the file).

Writers also back the file up first (the last few copies are kept) and replace it
through a temp file and a rename, so a crash cannot leave it half-written.
"""

from __future__ import annotations

import os
import re
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "BACKUPS_KEPT",
    "MergeResult",
    "atomic_write",
    "backup",
    "block_span",
    "entries",
    "match_key",
    "merge",
    "set_field",
]

#: How many `hosts.yaml.bak-*` copies a write keeps.
BACKUPS_KEPT = 5

_TOP_HOSTS = re.compile(r"^hosts:\s*(\{\s*\})?\s*(#.*)?$")


def block_span(lines: list[str], key: str) -> tuple[int, int] | None:
    """``(start, end)`` of one host's block in ``lines`` (with line ends), or None."""
    head = re.compile(rf"^  {re.escape(key)}\s*:\s*(#.*)?$")
    starts = [i for i, line in enumerate(lines) if head.match(line.rstrip("\r\n"))]
    if not starts:
        return None
    if len(starts) > 1:
        raise RuntimeError(f"expected one host entry named {key!r}, found {len(starts)}")
    start = starts[0]
    end = start + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() and not line.startswith("   ") and not line.startswith("\t"):
            break
        end += 1
    return start, end


def entries(text: str | None) -> dict[str, dict[str, Any]]:
    """The parsed ``hosts:`` mapping, for matching only. Empty on any parse problem."""
    if not text:
        return {}
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return {}
    hosts = data.get("hosts") if isinstance(data, dict) else None
    if not isinstance(hosts, dict):
        return {}
    return {str(k): (v if isinstance(v, dict) else {}) for k, v in hosts.items()}


def match_key(hosts: dict[str, dict[str, Any]], alias: str) -> str | None:
    """The key of the entry an enrolment of ``alias`` replaces, if there is one.

    By key, or by ``ssh_config_host``: a host enrolled as `web-1` and renamed `app` is
    still the machine `enroll web-1` means. Not by hostname — two accounts on one machine
    are two entries, and merging them would lose one.
    """
    if alias in hosts:
        return alias
    for key, entry in hosts.items():
        if entry.get("ssh_config_host") == alias:
            return key
    return None


@dataclass
class MergeResult:
    text: str
    replaced: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)


def merge(text: str, blocks: list[tuple[str, str | None, list[str]]]) -> MergeResult:
    """Replace or add host blocks; leave every other byte of ``text`` as it was.

    ``blocks`` holds ``(key, replaces, lines)``: ``replaces`` names the existing entry
    this block takes the place of (usually ``key`` itself; another name when the host is
    being renamed), or None to add it. ``lines`` are the block without line ends.
    """
    existing = list(entries(text))
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    result = MergeResult(text="")
    touched: set[str] = set()
    to_add: list[list[str]] = []

    for key, replaces, body in blocks:
        new = [line + "\n" for line in body]
        if not new or new[-1].strip():
            new.append("\n")
        span = block_span(lines, replaces) if replaces else None
        if span is None:
            to_add.append(new)
            result.added.append(key)
        else:
            start, end = span
            lines[start:end] = new
            result.replaced.append(key)
            touched.add(replaces or key)

    if to_add:
        hosts_at = next(
            (i for i, line in enumerate(lines) if _TOP_HOSTS.match(line.rstrip("\r\n"))), None
        )
        if hosts_at is None:
            if lines and lines[-1].strip():
                lines.append("\n")
            lines.append("hosts:\n")
            insert = len(lines)
        else:
            lines[hosts_at] = "hosts:\n"
            insert = hosts_at + 1
            while insert < len(lines) and (
                not lines[insert].strip() or lines[insert].startswith((" ", "\t", "#"))
            ):
                insert += 1
            # Top-of-section comments for the NEXT top-level key stay with it.
            while insert > hosts_at + 1 and lines[insert - 1].startswith("#"):
                insert -= 1
        add = [line for block in to_add for line in block]
        if insert > 0 and lines[insert - 1].strip() and lines[insert - 1] != "hosts:\n":
            add.insert(0, "\n")
        lines[insert:insert] = add

    result.kept = [k for k in existing if k not in touched]
    result.text = "".join(lines)
    return result


def set_field(text: str, key: str, name: str, new: str) -> str:
    """Set one field of one host to the single line ``new``; keep every other byte.

    The old value may be one line, or run on over deeper lines or a ``- item`` list.
    The result is parsed back, so a layout this does not understand is an error rather
    than a damaged file.
    """
    lines = text.splitlines(keepends=True)
    span = block_span(lines, key)
    if span is None:
        raise RuntimeError(f"no host entry named {key!r} in this file's usual layout")
    start, end = span
    at = next((i for i in range(start + 1, end) if lines[i].startswith(f"    {name}:")), None)
    if at is None:
        at = stop = end
        while at > start + 1 and not lines[at - 1].strip():
            at = stop = at - 1
        if not lines[at - 1].endswith("\n"):
            lines[at - 1] += "\n"
    else:
        stop = at + 1
        while stop < end and lines[stop].startswith(("     ", "    - ", "    ]")):
            stop += 1
    result = "".join([*lines[:at], new + "\n", *lines[stop:]])

    want = entries(text)
    want[key] = {**want[key], **yaml.safe_load(new)}
    if entries(result) != want:
        raise RuntimeError(f"could not edit {name!r} of {key!r} safely; edit hosts.yaml by hand")
    return result


def backup(path: Path, keep: int = BACKUPS_KEPT) -> Path | None:
    """Copy ``path`` to ``<path>.bak-<timestamp>`` and prune to the newest ``keep``."""
    if not path.is_file():
        return None
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = path.with_name(f"{path.name}.bak-{stamp}")
    n = 1
    while dest.exists():
        dest = path.with_name(f"{path.name}.bak-{stamp}-{n}")
        n += 1
    dest.write_bytes(path.read_bytes())
    dest.chmod(0o600)
    olds = sorted(path.parent.glob(f"{path.name}.bak-*"), key=lambda p: (p.stat().st_mtime, p.name))
    for old in olds[:-keep] if keep > 0 else olds:
        old.unlink(missing_ok=True)
    return dest


def atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    """Write ``text`` to ``path`` through a temp file in the same directory and a rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
