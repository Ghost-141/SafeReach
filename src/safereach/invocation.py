"""How this process was started, so printed follow-up commands work when pasted.

The recommended way to run safereach is ``uvx``, which puts no ``safereach`` on PATH. Every
message that said "run `safereach doctor --fix`" therefore named a command those users do
not have. Messages keep the short form in the source; :func:`runnable` rewrites it on the
way out, with the version that is running, when there is no lasting install behind it.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from . import __version__

__all__ = ["in_uv_cache", "is_ephemeral", "runnable"]

_COMMANDS = (
    "curl|discover|doctor|enroll|hosts|init|install|logs|provision|rename|"
    "setup|shim-build|shim-update|tools|unenroll|uninstall|update|validate"
)
_SHORT = re.compile(rf"(?<![\w@/.=-])(?<!uvx )(?<!-m )safereach (?=(?:{_COMMANDS})\b)")


def in_uv_cache(path: Path | str) -> bool:
    """Whether ``path`` is inside uv's cache, which `uv cache clean` or a prune deletes."""
    return any(
        part.startswith(("archive-v", "environments-v", "builds-v")) for part in Path(path).parts
    )


def is_ephemeral() -> bool:
    return in_uv_cache(sys.prefix) or in_uv_cache(Path(sys.prefix).resolve())


def runnable(text: str) -> str:
    """``text`` with each `safereach <command>` in the form that works on this machine."""
    if not is_ephemeral():
        return text
    return _SHORT.sub(f"uvx safereach@{__version__} ", text)
