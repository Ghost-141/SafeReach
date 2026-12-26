"""Set or remove one MCP server entry in an agent's config, as a text edit.

These files belong to the user: other servers, comments, key order, formatting. Parsing
and re-serialising loses some of that (and cannot read Zed's settings at all, which carry
comments), so only the characters of our own entry change.

A text edit can misjudge a layout nobody thought of. So every function here parses its own
result and compares it with the change that was meant; a mismatch raises
:class:`CannotEdit` and nothing is written. That check is the guarantee. The editing code
above it only has to be right for the layouts people use.
"""

from __future__ import annotations

import copy
import json
import re
import tomllib
from typing import Any

__all__ = ["CannotEdit", "edit_json", "edit_toml", "merge_entry", "parse_json"]


class CannotEdit(RuntimeError):
    """The file is valid but laid out in a way this tool will not edit."""


def merge_entry(old: Any, new: dict[str, Any]) -> dict[str, Any]:
    """Our ``command`` and ``args`` over the existing entry, keeping what the user added.

    `env`, timeouts, `enabled = false`, auto-approved tools: replacing the whole entry
    dropped all of them on every upgrade.
    """
    merged = dict(old) if isinstance(old, dict) else {}
    if "args" not in new:
        merged.pop("args", None)
    merged.update(new)
    return merged


# --------------------------------------------------------------------------------------
# JSON, optionally with comments and trailing commas
# --------------------------------------------------------------------------------------

_WS = " \t\r\n"


def _blank_jsonc(text: str) -> tuple[str, list[int]]:
    """Comments and trailing commas as spaces, every other character at the same offset.

    Also returns where the trailing commas were. Equal offsets are the point: spans found
    in the blanked text can be edited in the original.
    """
    out = list(text)
    trailing: list[int] = []
    comma: int | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
            comma = None
            continue
        if text.startswith(("//", "/*"), i):
            if text[i + 1] == "/":
                end = text.find("\n", i)
                end = len(text) if end < 0 else end
            else:
                end = text.find("*/", i + 2)
                end = len(text) if end < 0 else end + 2
            for j in range(i, end):
                if out[j] not in "\r\n":
                    out[j] = " "
            i = end
            continue
        if ch == ",":
            comma = i
        elif ch in "}]":
            if comma is not None:
                out[comma] = " "
                trailing.append(comma)
            comma = None
        elif ch not in _WS:
            comma = None
        i += 1
    return "".join(out), trailing


def parse_json(text: str, comments: bool = False) -> dict[str, Any]:
    """The object in ``text``; empty text is ``{}``. Raises ``ValueError`` otherwise."""
    if not text.strip():
        return {}
    data = json.loads(_blank_jsonc(text)[0] if comments else text)
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object at the top level")
    return data


def _skip(text: str, i: int) -> int:
    while i < len(text) and text[i] in _WS:
        i += 1
    return i


def _members(text: str, start: int) -> tuple[list[tuple[str, int, int, int]], int]:
    """``(key, key start, value start, value end)`` per member of the object at ``start``,
    and the offset of its closing brace. ``text`` is strict JSON from here on."""
    decoder = json.JSONDecoder()
    members: list[tuple[str, int, int, int]] = []
    i = _skip(text, start + 1)
    while text[i] != "}":
        key, end = decoder.raw_decode(text, i)
        value = _skip(text, _skip(text, end) + 1)  # past the colon
        _, stop = decoder.raw_decode(text, value)
        members.append((key, i, value, stop))
        i = _skip(text, stop)
        if text[i] == ",":
            i = _skip(text, i + 1)
    return members, i


def _line_indent(text: str, at: int) -> str:
    line = text[text.rfind("\n", 0, at) + 1 : at]
    return line[: len(line) - len(line.lstrip(" \t"))]


def _dump(value: Any, indent: str, step: str) -> str:
    body = json.dumps(value, indent=step or 2, ensure_ascii=False)
    return body.replace("\n", "\n" + indent)


def _insert(text: str, blank: str, start: int, key: str, value: Any, step: str) -> str:
    """Add a member at the top of the object at ``start``."""
    members, close = _members(blank, start)
    outer = _line_indent(text, start)
    inner = outer + step
    new = f"\n{inner}{json.dumps(key)}: {_dump(value, inner, step)}"
    if members:
        new += ","
        if "\n" not in text[start + 1 : members[0][1]]:
            new += f"\n{inner}"
    elif "\n" not in text[start + 1 : close]:
        new += f"\n{outer}"
    return text[: start + 1] + new + text[start + 1 :]


def _delete(text: str, blank: str, trailing: list[int], start: int, key: str) -> str:
    """Remove member ``key`` of the object at ``start``, with exactly one comma."""
    members, close = _members(blank, start)
    index = next(i for i, m in enumerate(members) if m[0] == key)
    _, begin, _, end = members[index]
    spans = [(begin, end)]
    after = [t for t in trailing if end <= t < close]
    if index < len(members) - 1:
        comma = blank.index(",", end)
        spans.append((comma, comma + 1))
    elif after:
        spans.append((after[0], after[0] + 1))
    elif index:
        comma = blank.index(",", members[index - 1][3])
        spans.append((comma, comma + 1))
    # Take the whole line when nothing else is on it. Never just its newline: the line
    # above may end in a `//` comment, which would then swallow what follows.
    line = text.rfind("\n", 0, begin)
    if line >= 0 and not text[line:begin].strip():
        rest = max(b for _, b in spans)
        stop = text.find("\n", rest)
        whole = stop >= 0 and not text[rest:stop].strip()
        spans[0] = (line if whole else line + 1, end)
    for a, b in sorted(spans, reverse=True):
        text = text[:a] + text[b:]
    return text


def edit_json(
    text: str, root: str, name: str, entry: dict[str, Any] | None, comments: bool = False
) -> str:
    """``text`` with ``root.name`` set to ``entry``, or removed when ``entry`` is None."""
    data = parse_json(text, comments)
    want = copy.deepcopy(data)
    if entry is None:
        if not isinstance(want.get(root), dict) or name not in want[root]:
            return text
        del want[root][name]
    else:
        want.setdefault(root, {})[name] = entry
    if not text.strip():
        return json.dumps(want, indent=2, ensure_ascii=False) + "\n"

    blank, trailing = _blank_jsonc(text) if comments else (text, [])
    top = blank.index("{")
    members, _ = _members(blank, top)
    # The file's own indent, read off its first member.
    step = _line_indent(text, members[0][1]) if members else "  "
    step = step or "  "
    spans = {key: (value, end) for key, _, value, end in members}
    if root not in spans:
        out = _insert(text, blank, top, root, {name: entry}, step)
    elif entry is None:
        out = _delete(text, blank, trailing, spans[root][0], name)
    else:
        servers, _ = _members(blank, spans[root][0])
        ours = next((m for m in servers if m[0] == name), None)
        if ours is None:
            out = _insert(text, blank, spans[root][0], name, entry, step)
        else:
            value = _dump(entry, _line_indent(text, ours[1]), step)
            out = text[: ours[2]] + value + text[ours[3] :]

    try:
        safe = parse_json(out, comments) == want
    except ValueError:
        safe = False
    if not safe:
        raise CannotEdit(f"could not edit '{root}' safely")
    return out


# --------------------------------------------------------------------------------------
# TOML
# --------------------------------------------------------------------------------------

_KEY = r"""(?:[A-Za-z0-9_-]+|"[^"\n]*"|'[^'\n]*')"""
_HEADER = re.compile(
    rf"^[ \t]*\[(\[)?[ \t]*({_KEY}(?:[ \t]*\.[ \t]*{_KEY})*)[ \t]*\]\]?[ \t]*(?:#.*)?$"
)


def _header(line: str) -> tuple[str, ...] | None:
    """The dotted path of a ``[table]`` line, without quotes; None for any other line."""
    match = _HEADER.match(line.rstrip("\r\n"))
    if not match:
        return None
    return tuple(k.strip("\"'") for k in re.findall(_KEY, match.group(2)))


def _sections(lines: list[str]) -> list[tuple[tuple[str, ...], int, int]]:
    starts = [(path, i) for i, line in enumerate(lines) if (path := _header(line)) is not None]
    ends = [i for _, i in starts[1:]] + [len(lines)]
    return [(path, i, end) for (path, i), end in zip(starts, ends, strict=False)]


def _assignment(lines: list[str], start: int, stop: int, key: str) -> tuple[int, int] | None:
    """The lines ``key = value`` takes, value included however many lines it runs to."""
    pattern = re.compile(rf"""^[ \t]*(?:{key}|"{key}"|'{key}')[ \t]*=""")
    for i in range(start, stop):
        if not pattern.match(lines[i]):
            continue
        for end in range(i + 1, stop + 1):
            try:
                tomllib.loads("".join(lines[i:end]))
            except tomllib.TOMLDecodeError:
                continue
            return i, end
    return None


def edit_toml(text: str, root: str, name: str, entry: dict[str, Any] | None) -> str:
    """``text`` with ``command`` and ``args`` of ``[root.name]`` set, or the table removed.

    ``entry`` holds only those two keys. The table's other keys and its sub-tables stay.
    """
    data = tomllib.loads(text)
    want = copy.deepcopy(data)
    present = isinstance(want.get(root), dict) and name in want[root]
    if entry is None:
        if not present:
            return text
        del want[root][name]
    else:
        entry = {"args": [], **entry}
        if not isinstance(want.setdefault(root, {}), dict):
            raise CannotEdit(f"'{root}' exists but is not a table")
        want[root][name] = {**(want[root].get(name) or {}), **entry}

    eol = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += eol
    sections = _sections(lines)
    ours = next((s for s in sections if s[0] == (root, name)), None)

    if entry is None:
        for path, start, end in reversed(sections):
            if path[:2] == (root, name):
                # Comments directly above the next header describe that one, so they stay.
                while end < len(lines) and end > start + 1 and lines[end - 1].startswith("#"):
                    end -= 1
                del lines[start:end]
    else:
        # json.dumps output is a valid TOML basic string or array of them.
        new = {
            key: f"{key} = {json.dumps(entry[key], ensure_ascii=False)}{eol}"
            for key in ("command", "args")
        }
        if ours is None:
            if lines and lines[-1].strip():
                lines.append(eol)
            lines += [f"[{root}.{name}]{eol}", new["command"], new["args"]]
        else:
            _, start, end = ours
            for key in ("args", "command"):
                span = _assignment(lines, start + 1, end, key)
                if span is None:
                    lines.insert(start + 1, new[key])
                    end += 1
                elif tomllib.loads("".join(lines[slice(*span)])) != {key: entry[key]}:
                    lines[slice(*span)] = [new[key]]
                    end -= span[1] - span[0] - 1

    out = "".join(lines)
    try:
        got = tomllib.loads(out)
    except tomllib.TOMLDecodeError:
        got = None
    if got is not None and root not in got and want.get(root) == {}:
        got[root] = {}  # removing the only [root.x] table removes root with it
    if got != want:
        raise CannotEdit(f"'{root}' is written in a form this tool does not edit")
    return out
