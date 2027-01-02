"""`setup` and `update`: the whole job in one command each.

Neither does anything of its own to a host or an agent. `setup` is `enroll` then `install`;
`update` is "get the newest release", then `install`, which also updates the hosts. What
they add is the deciding: which hosts, which agents, which version, and what is left to do.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml
from rich.markup import escape

from . import __version__, cli, discovery
from .config import Settings, load_settings
from .console import console
from .install import adapters as ad
from .invocation import is_ephemeral
from .validator import effective_allow

PYPI_URL = "https://pypi.org/pypi/safereach/json"

#: Generous, because hosts are tried at once and a slow login is not an unreachable host:
#: one real server takes 13 seconds to open a session.
PROBE_TIMEOUT = 20


def _sub_args(config: str | None, *argv: str) -> argparse.Namespace:
    """Arguments for another command, with that command's own defaults."""
    prefix = ["--config", config] if config else []
    return cli.build_parser().parse_args([*prefix, *argv])


def _settings(config: str | None) -> Settings | None:
    """hosts.yaml, or None when there is none yet. A broken one is an error, not "none"."""
    # load_settings falls back to the default file, which is not the one the user named.
    if config and not Path(config).expanduser().is_file():
        return None
    try:
        return load_settings(config)
    except FileNotFoundError:
        return None
    except (TypeError, yaml.YAMLError) as exc:
        raise RuntimeError(f"hosts.yaml could not be read: {escape(str(exc))}") from None


def _wait_for_desktop_to_quit(agents: list[ad.Adapter], ask: bool) -> None:
    """A running Claude Desktop can write its old settings back over the new ones."""
    for adapter in agents:
        if adapter.name != "claude-desktop" or not ask or not ad.desktop_running():
            continue
        if ad.read_registration(adapter).version != __version__:
            cli.say(f"{cli.WARN} Claude Desktop is open and may undo its part of this change.")
            cli._ask("   Quit it (⌘Q), then press Enter: ")


# --------------------------------------------------------------------------------------
# setup
# --------------------------------------------------------------------------------------


def _reachable() -> list[discovery.DiscoveredHost]:
    """Servers in ~/.ssh/config that a key already opens; says why the others are not."""
    names = discovery.candidate_aliases()
    if not names:
        return []
    cli.busy(
        f"Checking which of the {len(names)} server(s) in ~/.ssh/config you can reach",
        total=len(names),
    )
    with ThreadPoolExecutor(max_workers=8) as pool:
        found = list(
            pool.map(
                lambda n: discovery.discover(aliases=[n], timeout=PROBE_TIMEOUT, each=console.tick)[
                    0
                ],
                names,
            )
        )
    usable, seen = [], set()
    for host in found:
        target = (host.hostname, host.port, host.user)
        if not host.usable:
            cli.say(f"   skipped {host.alias}: {escape(host.detail)}")
        elif target in seen:
            cli.say(f"   skipped {host.alias}: same server and account as one already listed")
        else:
            seen.add(target)
            usable.append(host)
    return usable


def parse_choice(answer: str, names: list[str]) -> list[str]:
    """The hosts an answer names: Enter or `all`, `none`, numbers, names, or user@server."""
    words = answer.replace(",", " ").split()
    if not words or words == ["all"]:
        return list(names)
    if words == ["none"]:
        return []
    chosen: list[str] = []
    for word in words:
        if word.isdigit():
            if not 1 <= int(word) <= len(names):
                raise ValueError(f"there is no number {word} in the list")
            word = names[int(word) - 1]
        elif word.startswith("-"):  # ssh would read it as an option
            raise ValueError(f"{word} is not a server name")
        if word not in chosen:
            chosen.append(word)
    return chosen


def _choose_hosts(ask: bool, everything: bool) -> list[str] | None:
    """Which servers to set up, or None when nobody can be asked."""
    usable = _reachable()
    names = [h.alias for h in usable]
    if names:
        cli.say("\nServers you can set up:")
        for i, host in enumerate(usable, 1):
            cli.say(f"   {i}  {host.alias}  ({host.user}@{host.hostname})")
    if everything:
        return names
    if not ask:
        cli.say(
            f"{cli.BAD} no terminal to ask in: name the servers (`safereach setup web-1 db-1`), "
            "or pass --yes for every one you can reach"
        )
        return None
    question = (
        "\nSet up which? Enter for all, or numbers, names or user@server; `none` to stop: "
        if names
        else "\nNo reachable server in ~/.ssh/config. Type one as user@server, or Enter to stop: "
    )
    while True:
        try:
            return parse_choice(cli._ask(question), names)
        except ValueError as exc:
            cli.say(f"   {exc}")


def cmd_setup(args: argparse.Namespace) -> int:
    """Servers, then agents. Safe to run again: hosts already set up are left as they are."""
    ask = sys.stdin.isatty() and not args.yes
    settings = _settings(args.config)
    have = len(settings.hosts) if settings else 0
    hosts = list(args.hosts)
    failed: list[str] = []

    if not hosts and have:
        cli.say(f"{have} server(s) already set up. To add one: `safereach setup <server>`")
        if args.hardened:
            cli.say(f"{cli.BAD} --hardened needs to know which server: name it")
            return 2
    elif not hosts:
        chosen = _choose_hosts(ask, args.yes)
        if chosen is None:
            return 2
        if not chosen:
            cli.say(f"{cli.WARN} no server chosen, so nothing was set up")
            return 1
        hosts = chosen

    if hosts:
        enroll = _sub_args(args.config, "enroll", "--no-prompt")
        enroll.hosts, enroll.hardened = hosts, args.hardened
        # Names and logs take their defaults here; a sudo password has none, so still ask.
        enroll.ask_sudo = ask
        enroll.next_steps = False
        code = cli.cmd_enroll(enroll)
        if code:
            return code
        failed = [h for h in hosts if h not in enroll.enrolled]

    agents = ad.detect_all()
    if not agents:
        cli.say(
            f"\n{cli.WARN} the servers are ready, but no AI agent was found on this machine. "
            "Install one, then run `safereach setup` again."
        )
        return 1
    cli.say("")
    _wait_for_desktop_to_quit(agents, ask)
    code = cli.cmd_install(_sub_args(args.config, "install"))

    cli.say("")
    if failed:
        cli.say(f"{cli.BAD} not set up, for the reason given above: {', '.join(failed)}")
        cli.say(f"   Fix that, then run: safereach setup {' '.join(failed)}")
    if code:
        cli.say(f"{cli.BAD} setup did not finish: see the lines marked {cli.BAD} above")
    if code or failed:
        return 1
    cli.say(f"{cli.OK} SafeReach {__version__} is set up. Last step: quit and reopen your agents.")
    if hosts:
        cli.say("   To change a server's name: `safereach rename`; its logs: `safereach logs`.")
    return 0


# --------------------------------------------------------------------------------------
# update
# --------------------------------------------------------------------------------------


def latest_release() -> str | None:
    """The newest release on PyPI, or None when PyPI cannot be asked."""
    try:
        with urllib.request.urlopen(PYPI_URL, timeout=10) as resp:  # noqa: S310 - fixed https URL
            return str(json.load(resp)["info"]["version"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _update_through(latest: str, args: argparse.Namespace) -> int:
    """Hand over to the newest release: only it knows its own shim and its own steps."""
    if not shutil.which("uvx"):
        cli.say(
            f"{cli.BAD} {latest} is out and this is {__version__}. Upgrade the package the way "
            "you installed it (`pipx upgrade safereach`, say), then run `safereach update` again."
        )
        return 1
    cli.say(f"Updating SafeReach {__version__} → {latest}")
    cli.say("   Downloading it first; this can take a minute.")
    config = ["--config", args.config] if args.config else []
    yes = ["--yes"] if args.yes else []
    code = subprocess.run(
        ["uvx", "--refresh", f"safereach@{latest}", *config, "update", *yes], check=False
    ).returncode
    if is_ephemeral():
        return code
    # The `safereach` typed here is a lasting install, and it is still the old one.
    if (Path(sys.prefix) / "uv-receipt.toml").is_file() and shutil.which("uv"):
        own = subprocess.run(["uv", "tool", "install", f"safereach=={latest}"], check=False)
        return code or own.returncode
    cli.say(
        f"{cli.WARN} your own `safereach` command is still {__version__}: upgrade it the way you "
        "installed it. Your agents do not use it."
    )
    return code


def _registered_config(agents: list[ad.Adapter]) -> str | None:
    """The one --config the agents are registered with. `install` would drop it."""
    found = set()
    for adapter in agents:
        words = [str(a) for a in (ad._registered_entry(adapter) or {}).get("args") or []]
        path = None
        for i, word in enumerate(words):
            if word == "--config" and i + 1 < len(words):
                path = words[i + 1]
            elif word.startswith("--config="):
                path = word.partition("=")[2]
        found.add(path)
    if len(found) > 1:
        raise RuntimeError(
            "your agents use different hosts.yaml files. Update each group by name instead: "
            "`safereach --config FILE install AGENT`"
        )
    return found.pop() if found else None


def _offer_new_tools(config: str | None, ask: bool) -> int:
    """A host keeps its command list across releases, so newer commands stay off until asked."""
    settings = _settings(config)
    off = {}
    for host in settings.hosts.values() if settings else []:
        allowed = effective_allow(host.allow or cli.DEFAULT_ALLOW)
        missing = [t for t in cli.DEFAULT_ALLOW if t not in allowed]
        if missing:
            off[host.alias] = missing
    if not off:
        return 0
    cli.say("\nRead-only commands that new servers get, but these do not permit:")
    for alias, missing in off.items():
        cli.say(f"   {alias}: {', '.join(missing)}")
    # Never on --yes: this widens what an agent may do, so a person has to say so.
    if not ask:
        cli.say("   To permit them: `safereach tools add --all defaults`")
        return 0
    if cli._ask("Permit them? [y/N] ").strip().lower() not in ("y", "yes"):
        cli.say("   Left off. Later: `safereach tools add --all defaults`")
        return 0
    return cli.cmd_tools(_sub_args(config, "tools", "add", "--all", "defaults"))


def cmd_update(args: argparse.Namespace) -> int:
    """Newest release, every agent that already uses SafeReach, every host behind."""
    ask = sys.stdin.isatty() and not args.yes
    cli.busy("Looking up the newest release")
    latest = latest_release()
    if latest is None:
        cli.say(f"{cli.WARN} could not ask PyPI for the newest release; staying on {__version__}")
    elif ad.is_newer(latest, __version__):
        return _update_through(latest, args)

    # Only agents that have it: one the user took SafeReach out of must not get it back.
    agents = [a for a in ad.detect_all() if ad.read_registration(a).state == "registered"]
    if not agents:
        cli.say(f"{cli.WARN} no agent uses SafeReach yet. Run `safereach setup` first.")
        return 1
    config = args.config or _registered_config(agents)
    _wait_for_desktop_to_quit(agents, ask)
    code = cli.cmd_install(_sub_args(config, "install", *(a.name for a in agents)))
    code = _offer_new_tools(config, ask) or code

    cli.say("")
    if code:
        cli.say(f"{cli.BAD} the update did not finish: see the lines marked {cli.BAD} above")
        return 1
    cli.say(f"{cli.OK} SafeReach {__version__} is in place.")
    return 0
