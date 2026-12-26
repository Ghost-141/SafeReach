"""Per-agent MCP registration.

Every agent wants the same information — a command and its arguments — in a slightly
different place and under a slightly different key. So this is one canonical server spec
plus a thin adapter per agent, and adding an agent is a table entry rather than code.

Two shape exceptions are easy to get wrong and fail silently: VS Code uses ``servers``
rather than ``mcpServers``, and Zed uses ``context_servers``.

The rule that matters most here: these files hold the user's *other* MCP servers.
Clobbering them would be the worst thing this tool could do on first run, so every write
merges into existing content, backs the file up first, and is idempotent. The edits
themselves are in :mod:`.textedit`.
"""

from __future__ import annotations

import contextlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..hostsfile import atomic_write
from ..invocation import in_uv_cache
from .textedit import CannotEdit, edit_json, edit_toml, merge_entry, parse_json

__all__ = [
    "ADAPTERS",
    "Adapter",
    "Registration",
    "ServerSpec",
    "detect_all",
    "desktop_running",
    "pinned_version",
    "read_registration",
    "server_processes",
]

SERVER_KEY = "safereach"


@dataclass(frozen=True)
class ServerSpec:
    """The canonical registration, rendered per agent."""

    command: str = "safereach"
    args: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"command": self.command}
        if self.args:
            out["args"] = list(self.args)
        return out


@dataclass(frozen=True)
class Adapter:
    name: str
    label: str
    kind: str  # "json" | "toml" | "command"
    root_key: str = "mcpServers"
    path_factory: Callable[[], Path | None] | None = None
    probe: Callable[[], bool] | None = None
    install_cmd: Callable[[ServerSpec], list[str]] | None = None
    uninstall_cmd: Callable[[], list[str]] | None = None
    #: The agent itself accepts comments and trailing commas in this file. Only then do we:
    #: elsewhere, a file the agent cannot parse must not be reported as registered.
    comments: bool = False

    def config_path(self) -> Path | None:
        return self.path_factory() if self.path_factory else None

    def detected(self) -> bool:
        if self.probe is not None:
            return self.probe()
        path = self.config_path()
        # A present parent directory is the signal: the agent is installed even if it
        # has never written a config yet.
        return bool(path and (path.exists() or path.parent.is_dir()))


# --------------------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------------------


def _home() -> Path:
    return Path.home()


def _xdg_config() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", _home() / ".config"))


def _claude_desktop_path() -> Path:
    system = platform.system()
    if system == "Darwin":
        return _home() / "Library/Application Support/Claude/claude_desktop_config.json"
    if system == "Windows":
        base = os.environ.get("APPDATA", str(_home() / "AppData/Roaming"))
        return Path(base) / "Claude/claude_desktop_config.json"
    return _xdg_config() / "Claude/claude_desktop_config.json"


def _claude_code_path() -> Path:
    """Where `claude mcp add --scope user` keeps user-scope servers."""
    custom = os.environ.get("CLAUDE_CONFIG_DIR")
    return (Path(custom).expanduser() if custom else _home()) / ".claude.json"


def _vscode_path() -> Path:
    """The default profile's MCP file, which `code --add-mcp` writes."""
    system = platform.system()
    if system == "Darwin":
        base = _home() / "Library/Application Support"
    elif system == "Windows":
        base = Path(os.environ.get("APPDATA", str(_home() / "AppData/Roaming")))
    else:
        base = _xdg_config()
    return base / "Code/User/mcp.json"


def _has(binary: str) -> bool:
    return shutil.which(binary) is not None


# --------------------------------------------------------------------------------------
# The table
# --------------------------------------------------------------------------------------

ADAPTERS: dict[str, Adapter] = {
    "claude-code": Adapter(
        name="claude-code",
        label="Claude Code",
        kind="command",
        probe=lambda: _has("claude"),
        install_cmd=lambda spec: [
            "claude",
            "mcp",
            "add",
            SERVER_KEY,
            "--scope",
            "user",
            "--",
            spec.command,
            *spec.args,
        ],
        uninstall_cmd=lambda: ["claude", "mcp", "remove", SERVER_KEY, "--scope", "user"],
    ),
    "claude-desktop": Adapter(
        name="claude-desktop",
        label="Claude Desktop",
        kind="json",
        root_key="mcpServers",
        path_factory=_claude_desktop_path,
    ),
    "codex": Adapter(
        name="codex",
        label="Codex CLI",
        kind="toml",
        root_key="mcp_servers",
        path_factory=lambda: _home() / ".codex" / "config.toml",
    ),
    "cursor": Adapter(
        name="cursor",
        label="Cursor",
        kind="json",
        root_key="mcpServers",
        path_factory=lambda: _home() / ".cursor" / "mcp.json",
    ),
    "windsurf": Adapter(
        name="windsurf",
        label="Windsurf",
        kind="json",
        root_key="mcpServers",
        path_factory=lambda: _home() / ".codeium" / "windsurf" / "mcp_config.json",
    ),
    "vscode": Adapter(
        name="vscode",
        label="VS Code / Copilot",
        kind="command",
        root_key="servers",  # not mcpServers
        comments=True,
        probe=lambda: _has("code"),
        install_cmd=lambda spec: [
            "code",
            "--add-mcp",
            json.dumps({"name": SERVER_KEY, **spec.as_dict()}),
        ],
    ),
    "zed": Adapter(
        name="zed",
        label="Zed",
        kind="json",
        root_key="context_servers",  # not mcpServers
        path_factory=lambda: _xdg_config() / "zed" / "settings.json",
        comments=True,
    ),
    "gemini": Adapter(
        name="gemini",
        label="Gemini CLI",
        kind="json",
        root_key="mcpServers",
        path_factory=lambda: _home() / ".gemini" / "settings.json",
        comments=True,
    ),
}


def detect_all() -> list[Adapter]:
    return [a for a in ADAPTERS.values() if a.detected()]


# --------------------------------------------------------------------------------------
# Writing
# --------------------------------------------------------------------------------------


#: How many of our own backups of one config file are kept.
BACKUPS_KEPT = 5
_BACKUP_NAME = re.compile(r"\.bak-[0-9]{8}-[0-9]{6}(?:-[0-9]+)?$")


def backup(path: Path) -> Path | None:
    """Copy ``path`` beside itself with a timestamp, and drop all but the newest few.

    Agent configs hold other servers' tokens, so copies must not pile up for ever. Only
    names in exactly our own format are ever deleted.
    """
    if not path.is_file():
        return None
    stamp = time.strftime("%Y%m%d-%H%M%S")
    base = f"{path.name}.bak-{stamp}"
    # One past the highest used this second, not the first free: pruning frees low ones,
    # and reusing them would put the newest copy first in line for deletion.
    used = [
        int(p.name[len(base) + 1 :] or 0)
        for p in path.parent.iterdir()
        if re.fullmatch(re.escape(base) + r"(?:-[0-9]+)?", p.name)
    ]
    dest = path.with_name(f"{base}-{max(used) + 1}" if used else base)
    shutil.copy2(path, dest)
    ours = sorted(
        (
            p
            for p in path.parent.iterdir()
            if p.name.startswith(path.name + ".bak-")
            and _BACKUP_NAME.fullmatch(p.name[len(path.name) :])
        ),
        key=lambda p: [int(n) for n in re.findall(r"[0-9]+", p.name[len(path.name) :])],
    )
    for old in ours[:-BACKUPS_KEPT]:
        old.unlink(missing_ok=True)
    return dest


def _read(path: Path) -> str:
    """The file's text with its line endings as they are; empty when there is no file."""
    return path.read_bytes().decode("utf-8") if path.is_file() else ""


def _write(path: Path, text: str) -> None:
    """Back up, then replace the file in one step, keeping its mode.

    Through a symlink to the real file: a dotfiles repository links these, and replacing
    the link itself would silently detach it.
    """
    target = path.resolve()
    backup(target)
    mode = target.stat().st_mode & 0o777 if target.is_file() else 0o600
    atomic_write(target, text, mode)


def _by_hand(path: Path, why: object, spec: ServerSpec) -> RuntimeError:
    return RuntimeError(
        f"{path}: {why}. Nothing was changed; add the server by hand with command "
        f"`{' '.join([spec.command, *spec.args])}`"
    )


def apply_json(
    path: Path, root_key: str, spec: ServerSpec, remove: bool = False, comments: bool = False
) -> str:
    text = _read(path)
    try:
        data = parse_json(text, comments)
    except ValueError as exc:
        raise RuntimeError(
            f"{path} is not valid JSON ({exc}). Refusing to overwrite it — "
            "fix or move the file and re-run."
        ) from exc
    servers = data.get(root_key, {})
    if not isinstance(servers, dict):
        raise RuntimeError(f"{path}: '{root_key}' exists but is not an object")

    present = SERVER_KEY in servers
    if remove and not present:
        return "not present"
    entry = None if remove else merge_entry(servers.get(SERVER_KEY), spec.as_dict())
    if present and servers[SERVER_KEY] == entry:
        return "already up to date"
    try:
        new = edit_json(text, root_key, SERVER_KEY, entry, comments)
    except CannotEdit as exc:
        raise _by_hand(path, exc, spec) from exc
    _write(path, new)
    return "removed" if remove else "updated" if present else "added"


def apply_toml(path: Path, root_key: str, spec: ServerSpec, remove: bool = False) -> str:
    """Edit only our own section, leaving the rest of the file byte-for-byte intact."""
    import tomllib

    text = _read(path)
    try:
        servers = tomllib.loads(text).get(root_key)
        present = isinstance(servers, dict) and SERVER_KEY in servers
        new = edit_toml(text, root_key, SERVER_KEY, None if remove else spec.as_dict())
    except tomllib.TOMLDecodeError as exc:
        raise RuntimeError(
            f"{path} is not valid TOML ({exc}). Refusing to change it — fix the file and re-run."
        ) from exc
    except CannotEdit as exc:
        raise _by_hand(path, exc, spec) from exc

    if remove and not present:
        return "not present"
    if new == text:
        return "already up to date"
    _write(path, new)
    return "removed" if remove else "updated" if present else "added"


def _run_cli(cmd: list[str]) -> str | None:
    """Run one agent CLI command; None on success, else what to report."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    except FileNotFoundError:
        return f"failed: {cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return "timed out"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        return f"failed: {detail[-1] if detail else proc.returncode}"
    return None


def _claude_add_json(entry: dict[str, Any]) -> list[str]:
    return ["claude", "mcp", "add-json", SERVER_KEY, json.dumps(entry), "--scope", "user"]


def _apply_claude_code(adapter: Adapter, spec: ServerSpec) -> str:
    """Replace Claude Code's entry through its CLI, putting the old one back on failure.

    `claude mcp add` refuses to overwrite, so the old entry has to go first. When the add
    then failed, the user was left with no registration at all.
    """
    old = _registered_entry(adapter)
    new = merge_entry(old, spec.as_dict())
    if old is not None and {"args": [], **old} == {"args": [], **new}:
        return "already up to date"
    assert adapter.install_cmd is not None and adapter.uninstall_cmd is not None
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        subprocess.run(
            adapter.uninstall_cmd(), capture_output=True, text=True, timeout=30, check=False
        )
    # The plain form unless there is something of the user's to carry over.
    extras = {k: v for k, v in new.items() if k not in ("command", "args") and v}
    extras.pop("type", None)
    failed = _run_cli(_claude_add_json(new) if extras else adapter.install_cmd(spec))
    if failed is None:
        return "registered"
    if old is None:
        return failed
    if _registered_entry(adapter) == old:
        return f"{failed} (the previous registration is unchanged)"
    if _run_cli(_claude_add_json(old)) is None:
        return f"{failed} (the previous registration was put back)"
    # Names only: an entry's env can hold secrets, and this line gets pasted into issues.
    return (
        f"{failed}, and the previous registration could not be put back. Add it with: "
        f"{' '.join(adapter.install_cmd(spec))}"
    )


def _remove_vscode(adapter: Adapter, spec: ServerSpec) -> str:
    """VS Code has a command to add a server and none to remove one, so edit its file."""
    path = _vscode_path()
    if path.is_file():
        result = apply_json(path, adapter.root_key, spec, remove=True, comments=True)
        if result == "removed":
            return result
    return (
        f"not present in {path}. If VS Code still lists it (another profile), remove it there "
        "with the command `MCP: List Servers`"
    )


def apply_command(adapter: Adapter, spec: ServerSpec, remove: bool = False) -> str:
    if adapter.name == "claude-code" and not remove:
        return _apply_claude_code(adapter, spec)
    if adapter.name == "vscode":
        if remove:
            return _remove_vscode(adapter, spec)
        entry = merge_entry(_registered_entry(adapter), spec.as_dict())
        failed = _run_cli(["code", "--add-mcp", json.dumps({"name": SERVER_KEY, **entry})])
        return failed or "registered"
    builder = adapter.uninstall_cmd
    if builder is None:
        return "failed: this agent has no command to remove a server"
    if read_registration(adapter).state == "absent":
        return "not present"
    return _run_cli(builder()) or "removed"


def apply(adapter: Adapter, spec: ServerSpec, remove: bool = False) -> str:
    if adapter.kind == "command":
        return apply_command(adapter, spec, remove)
    path = adapter.config_path()
    if path is None:
        return "failed: this agent has no known config file"
    if adapter.kind == "json":
        return apply_json(path, adapter.root_key, spec, remove, adapter.comments)
    if adapter.kind == "toml":
        return apply_toml(path, adapter.root_key, spec, remove)
    raise ValueError(f"unknown adapter kind {adapter.kind!r}")


PACKAGE = "safereach"


def resolve_command(mode: str = "auto", version: str | None = None) -> ServerSpec:
    """How the agent should launch the server.

    ``uvx`` is the default because it is the one form that works identically for every
    agent — Claude Code, Codex, Cursor, Windsurf, Zed, Gemini — without depending on a
    venv path that only exists on the machine where it was created. A registration
    pointing at ``/home/you/proj/.venv/bin/...`` breaks the moment anything moves.

    **The version is always pinned.** Bare ``uvx safereach`` refetches from PyPI on
    every launch, which for a tool holding production SSH keys is a standing
    supply-chain exposure on the component whose whole job is being a security boundary.
    Pinning keeps the convenience without the exposure; upgrades stay deliberate.
    """
    if mode == "uvx" or (mode == "auto" and shutil.which("uvx")):
        pinned = f"{PACKAGE}@{version}" if version else PACKAGE
        return ServerSpec(command="uvx", args=[pinned])
    # `uvx` puts its own throwaway environment first on PATH. A path in there works today
    # and disappears with the next cache clean, so look past it.
    lasting = os.pathsep.join(
        d
        for d in os.environ.get("PATH", "").split(os.pathsep)
        if d and not in_uv_cache(d) and not in_uv_cache(Path(d).resolve())
    )
    found = shutil.which("safereach", path=lasting)
    if found:
        return ServerSpec(command=found)
    if in_uv_cache(sys.prefix) or in_uv_cache(Path(sys.prefix).resolve()):
        raise RuntimeError(
            "no lasting install of safereach to register: this one runs from uv's cache. Use "
            f"`--launcher uvx`, or run `uv tool install {PACKAGE}"
            f"{'==' + version if version else ''}` first"
        )
    return ServerSpec(command=sys.executable, args=["-m", "safereach"])


# --------------------------------------------------------------------------------------
# Reading a registration back
# --------------------------------------------------------------------------------------

_PIN = re.compile(r"(?:^|[/\s=])safereach(?:@|==)([0-9][0-9A-Za-z.+-]*)")


@dataclass(frozen=True)
class Registration:
    """What an agent's config says about safereach, as far as it can be read."""

    state: str  # "registered" | "absent" | "unreadable" | "unknown"
    version: str | None = None  # the pinned version, when the command carries one
    command: str = ""
    path: Path | None = None

    @property
    def pinned(self) -> bool:
        return self.version is not None


def pinned_version(entry: dict[str, Any]) -> str | None:
    """``0.5.2`` from a registered ``uvx safereach@0.5.2`` (or ``safereach==0.5.2``)."""
    words = [str(entry.get("command") or ""), *(str(a) for a in entry.get("args") or [])]
    for word in words:
        m = _PIN.search(word)
        if m:
            return m.group(1)
    return None


def is_newer(found: str | None, than: str) -> bool:
    """Whether release ``found`` is later than ``than``. False when either is not X.Y.Z."""
    try:
        a, b = (tuple(int(p) for p in (v or "").split(".")) for v in (found, than))
    except ValueError:
        return False
    return a > b


def _entry_from_file(adapter: Adapter, path: Path) -> dict[str, Any] | None:
    text = _read(path)
    if adapter.kind == "toml":
        import tomllib

        data: Any = tomllib.loads(text)
    else:
        data = parse_json(text, adapter.comments)
    servers = data.get(adapter.root_key) if isinstance(data, dict) else None
    entry = servers.get(SERVER_KEY) if isinstance(servers, dict) else None
    return entry if isinstance(entry, dict) else None


def _registration_file(adapter: Adapter) -> Path | None:
    """The file an agent's entry is read from, including for those written through a CLI."""
    if adapter.name == "claude-code":
        return _claude_code_path()
    if adapter.name == "vscode":
        return _vscode_path()
    return adapter.config_path()


def _registered_entry(adapter: Adapter) -> dict[str, Any] | None:
    """The agent's current safereach entry, or None when absent or unreadable."""
    path = _registration_file(adapter)
    if path is None or not path.is_file():
        return None
    try:
        return _entry_from_file(adapter, path)
    except Exception:  # noqa: BLE001 - callers treat "cannot tell" as "nothing to keep"
        return None


def read_registration(adapter: Adapter) -> Registration:
    """Read safereach's entry back from the agent's own config.

    Claude Code and VS Code are registered through their CLIs but keep the entry in a JSON
    file that can be read. VS Code may hold it in another profile's file instead, so for
    it a missing entry is ``unknown`` rather than ``absent``.
    """
    missing = "unknown" if adapter.name == "vscode" else "absent"
    path = _registration_file(adapter)
    if path is None or not path.is_file():
        return Registration(missing, path=path)
    try:
        entry = _entry_from_file(adapter, path)
    except Exception:  # noqa: BLE001 - any parse problem is reported, not raised
        return Registration("unreadable", path=path)
    if entry is None:
        return Registration(missing, path=path)
    command = " ".join([str(entry.get("command") or ""), *map(str, entry.get("args") or [])])
    return Registration("registered", pinned_version(entry), command.strip(), path)


def desktop_running() -> bool:
    """Whether the Claude Desktop app is running (macOS only; False elsewhere).

    A running Desktop keeps its config in memory and can write it back over an edit made
    underneath it — the likely way a 0.5.0 pin came back after `install`.
    """
    if platform.system() != "Darwin":
        return False
    # By executable path, not `pgrep -x Claude`: on macOS that misses the app (seen on
    # the machine this was written for), and the Claude Code helper is also "claude".
    try:
        proc = subprocess.run(
            ["ps", "-axo", "comm="], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return any(
        line.strip().endswith("/Claude.app/Contents/MacOS/Claude")
        for line in proc.stdout.splitlines()
    )


def _installed_version(script: str) -> str:
    """The safereach version beside a ``.../bin/safereach`` script (uvx's cached env)."""
    if not script.endswith("/safereach"):
        return "?"
    env = Path(script).parent.parent
    found = sorted(env.glob("lib/python*/site-packages/safereach-*.dist-info"))
    if not found:
        return "?"
    return found[-1].name[len("safereach-") : -len(".dist-info")]


def _server_args_only(rest: list[str]) -> bool:
    """True when ``rest`` holds nothing but ``--config X`` pairs: the stdio server."""
    i = 0
    while i < len(rest):
        if rest[i] == "--config" and i + 1 < len(rest):
            i += 2
        elif rest[i].startswith("--config="):
            i += 1
        else:
            return False
    return True


def server_processes() -> list[tuple[int, str, str]]:
    """Running safereach MCP servers as ``(pid, version, command)``; version may be ``?``.

    Recognised by their launch command: ``uvx safereach@X`` (the pinned form `install`
    writes), a ``.../bin/safereach`` script, or ``python -m safereach`` — each followed by
    nothing but ``--config``. A subcommand (``safereach@X doctor``) is not a server.
    """
    try:
        proc = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,command="],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    me, parent = os.getpid(), os.getppid()
    out: list[tuple[int, str, str]] = []
    parents: dict[int, int] = {}
    for line in proc.stdout.splitlines():
        pid_s, _, rest = line.strip().partition(" ")
        ppid_s, _, command = rest.strip().partition(" ")
        if not pid_s.isdigit() or int(pid_s) in (me, parent) or "safereach" not in command:
            continue
        parents[int(pid_s)] = int(ppid_s) if ppid_s.isdigit() else 0
        words = command.split()
        for i, word in enumerate(words):
            pin = _PIN.search(" " + word)
            is_script = word == "safereach" or word.endswith("/safereach")
            is_module = word == "safereach" and i > 0 and words[i - 1] == "-m"
            if (pin or is_script or is_module) and _server_args_only(words[i + 1 :]):
                version = pin.group(1) if pin else _installed_version(word)
                out.append((int(pid_s), version, command))
                break
    # `uvx safereach@X` execs or spawns the real server; one agent's server is one entry.
    # Keep the launcher (it carries the pinned version) and drop a child under it.
    listed = {pid for pid, _v, _c in out}
    kept = [row for row in out if parents.get(row[0]) not in listed]
    by_pid = {pid: v for pid, v, _c in out}
    return [
        (
            pid,
            v
            if v != "?"
            else next((by_pid[c] for c, p in parents.items() if p == pid and c in by_pid), v),
            c,
        )
        for pid, v, c in kept
    ]
