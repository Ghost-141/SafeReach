"""Command-line interface.

``safereach`` with no subcommand runs the MCP server over stdio. Everything else is
setup and diagnostics for the tool itself.

**Stdout discipline:** in server mode stdout is the JSON-RPC channel, so nothing here may
print to it before or during ``run()``. All human output in this module goes through
:func:`say`, which writes to stderr. A single stray print corrupts the protocol and the
agent sees an opaque parse failure — it is the most common way a working MCP server looks
broken.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml
from rich.markup import escape

from . import __version__, curltargets, fingerprints, hostsfile, logsources, naming, shimbuild, sudo
from .audit import AuditLog
from .config import (
    DEFAULT_CONFIG_PATH,
    HostConfig,
    Settings,
    load_command_spec,
    load_settings,
    resolve_data_file,
)
from .console import console, status_mark, status_table
from .discovery import scp_command, ssh_command
from .install import adapters as ad
from .invocation import is_ephemeral, runnable
from .ssh import SHELL_ANSWERED, SSHError, SSHPool, unrestricted_key_message
from .validator import (
    BUILTIN_DENY_PATHS,
    Rejected,
    check_log_dir,
    check_log_source,
    docker_host_deny_targets,
    effective_allow,
    render,
    validate,
)
from .versioning import fingerprint

OK = "ok"
WARN = "!!"
BAD = "XX"


def say(*parts: Any) -> None:
    """Human-facing output. Always stderr — stdout belongs to the protocol.

    Routed through the shared console so markup composes with the tables, and so there
    is exactly one place that could ever be pointed at the wrong stream.
    """
    console.print(runnable(" ".join(str(p) for p in parts)), markup=True, highlight=False)


#: Shown while waiting; see `_Console.busy`. The next line of output ends it.
busy = console.busy


# --------------------------------------------------------------------------------------
# init
# --------------------------------------------------------------------------------------


def cmd_init(args: argparse.Namespace) -> int:
    dest = Path(args.path).expanduser() if args.path else DEFAULT_CONFIG_PATH
    if dest.exists() and not args.force:
        say(f"{WARN} {dest} already exists (use --force to overwrite)")
        return 1

    template = resolve_data_file("hosts.example.yaml").read_text(encoding="utf-8")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(template, encoding="utf-8")
    # Contains hostnames, usernames and key paths.
    dest.chmod(0o600)
    say(f"{OK} wrote {dest} (mode 0600)")
    say("   Edit it, then run: safereach doctor")
    return 0


# --------------------------------------------------------------------------------------
# install / uninstall
# --------------------------------------------------------------------------------------


def cmd_install(args: argparse.Namespace) -> int:
    _read_stdin_password(args)
    try:
        return _cmd_install(args)
    finally:
        sudo.forget_all()


def _cmd_install(args: argparse.Namespace) -> int:
    detected = ad.detect_all()

    if args.list:
        table = status_table("", "Agent", "Config", title="Detected agents")
        for adapter in ad.ADAPTERS.values():
            path = adapter.config_path()
            where = str(path) if path else f"via the `{adapter.name}` CLI"
            table.add_row(
                status_mark("ok") if adapter in detected else "[muted]--[/muted]",
                adapter.label,
                f"[path]{where}[/path]" if adapter in detected else f"[muted]{where}[/muted]",
            )
        console.print(table)
        return 0

    if args.agents:
        unknown = [a for a in args.agents if a not in ad.ADAPTERS]
        if unknown:
            say(f"{BAD} unknown agent(s): {', '.join(unknown)}")
            say(f"   available: {', '.join(sorted(ad.ADAPTERS))}")
            return 2
        targets = [ad.ADAPTERS[a] for a in args.agents]
    elif args.all:
        targets = detected
    else:
        targets = detected
        if not targets:
            say(f"{WARN} no agents detected. Name one explicitly:")
            say(f"   safereach install {' | '.join(sorted(ad.ADAPTERS))}")
            return 1
        say("Registering with detected agents: " + ", ".join(a.label for a in targets))

    if args.remove:
        spec = ad.ServerSpec()  # removal goes by name; how it was launched does not matter
    else:
        try:
            spec = ad.resolve_command(
                mode=args.launcher, version=None if args.unpinned else __version__
            )
        except RuntimeError as exc:
            say(f"{BAD} {exc}")
            return 2
    if args.config:
        spec = ad.ServerSpec(
            command=spec.command,
            args=[*spec.args, "--config", str(Path(args.config).expanduser())],
        )

    if not args.remove:
        say(f"   server command: {spec.command} {' '.join(spec.args)}".rstrip())

    failures = 0
    restart: list[str] = []
    wanted = ad.pinned_version(spec.as_dict())
    for adapter in targets:
        if not args.remove and not args.force:
            # `uvx safereach install` runs whatever version uv has cached. An old one used to
            # repoint every agent backwards and call it "updated".
            before = ad.read_registration(adapter)
            if ad.is_newer(before.version, __version__):
                say(
                    f"{BAD} {adapter.label}: already on {before.version}, newer than this "
                    f"{__version__}; left alone. Run `uvx safereach@latest install`, or pass "
                    "--force to go back to this version."
                )
                failures += 1
                continue
        if adapter.name == "claude-desktop" and ad.desktop_running():
            say(
                f"{WARN} Claude Desktop is running: quit it (⌘Q) first, or it may write its "
                "old settings back over this change."
            )
        busy(f"{adapter.label}: {'removing' if args.remove else 'registering'}", keep=False)
        try:
            result = ad.apply(adapter, spec, remove=args.remove)
        except Exception as exc:  # noqa: BLE001 - report and continue to other agents
            say(f"{BAD} {adapter.label}: {exc}")
            failures += 1
            continue
        mark = BAD if result.startswith(("failed", "timed out")) else OK
        if args.remove and "If VS Code still lists it" in result:
            mark = WARN
        # `code --add-mcp` hands over to a running window, which writes the file when it
        # gets to it: reading back at once would report a failure that is only a delay.
        if mark == OK and not args.remove and adapter.name != "vscode":
            # Read it back: a write returning is not the agent's config saying so.
            reg = ad.read_registration(adapter)
            if reg.state == "absent":
                mark, result = BAD, f"{result}, but its config has no safereach entry afterwards"
            elif reg.state == "registered" and wanted and reg.version != wanted:
                mark, result = BAD, f"{result}, but its config says {reg.version or 'unpinned'}"
            elif reg.state == "registered":
                result += f" (reads back as {reg.version or 'unpinned'})"
        if mark == BAD:
            failures += 1
        elif result.startswith(("added", "updated", "registered", "removed")):
            restart.append(adapter.label)
        say(f"{mark} {adapter.label}: {result}")

    if restart:
        say(f"\nRestart {', '.join(restart)} to pick up the change.")
    if not args.remove and not args.no_host_check:
        failures += _check_hosts_after_install(args)
    if not args.remove:
        older = sorted(
            {v for _pid, v, _cmd in ad.server_processes() if v not in ("?", __version__)}
        )
        if older:
            say(
                f"{WARN} safereach servers from {', '.join(older)} are still running: restart "
                "the agents that started them (`safereach doctor --processes` lists them)."
            )
    return 1 if failures else 0


async def _shim_states(settings: Settings, expected: str) -> list[tuple[str, str, str]]:
    """``(alias, state, detail)`` per host: current, older, unknown, none or unreachable."""
    pool = SSHPool(settings.defaults)

    async def one(host: HostConfig) -> tuple[str, str, str]:
        try:
            version, _code = await pool.shim_probe(host)
        except SSHError as exc:
            return host.alias, "unreachable", str(exc).splitlines()[0][:120]
        finally:
            console.tick()
        if version is None:
            return host.alias, "none", ""
        return host.alias, fingerprints.classify(version, expected), version

    try:
        return list(await asyncio.gather(*(one(h) for h in settings.hosts.values())))
    finally:
        await pool.close()


def _check_hosts_after_install(args: argparse.Namespace) -> int:
    """After repointing the agents, bring every host that is behind onto this shim.

    `install` used to change nothing on a host, so after a release that changed the
    shim every host kept the old one and the agent refused them all — which looked like
    "the update did not reach the servers". Now one command does both: hosts on a known
    OLDER shim are updated exactly as `doctor --fix` would (asking for a sudo password
    where needed, proved with the enrolled key). A host on a newer shim is never touched.
    `--no-host-update` only reports; `--no-host-check` skips all of it.

    Returns the number of hosts that needed an update and did not get one.
    """
    try:
        settings = load_settings(args.config)
    except FileNotFoundError:
        return 0  # nothing enrolled yet
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        say(
            f"\n{BAD} hosts.yaml could not be read, so no host was checked or updated, and the "
            "agents cannot start safereach until it is fixed:"
        )
        console.print(f"   {exc}", markup=False)
        return 1
    if not settings.hosts:
        return 0
    expected = fingerprint(load_command_spec())
    say("")
    busy(
        f"Checking {len(settings.hosts)} host(s) against this version's shim {expected}",
        total=len(settings.hosts),
    )
    try:
        states = asyncio.run(_shim_states(settings, expected))
    except Exception as exc:  # noqa: BLE001 - a check, never a reason to fail install
        say(f"{WARN} could not check the hosts: {exc}")
        return 0
    by: dict[str, list[str]] = {}
    for alias, state, detail in states:
        label = alias
        if state == "older":
            label = f"{alias} ({fingerprints.describe(detail)})"
        elif state == "unreachable":
            label = f"{alias}: {detail}"
        by.setdefault(state, []).append(label)

    failed = 0
    older = [alias for alias, state, _ in states if state == "older"]
    if older and args.no_host_update:
        say(
            f"{WARN} {len(older)} host(s) still run an older shim, and this version "
            f"refuses them until they are updated: {', '.join(by['older'])}"
        )
        say("   Update them now:  safereach doctor --fix")
    elif older:
        say(f"   updating {len(older)} host(s) on an older shim: {', '.join(by['older'])}")
        try:
            shim_path, built = _build_shim()
        except RuntimeError as exc:
            say(f"{BAD} could not build the shim: {exc}")
            return len(older)
        for alias in older:
            ok, detail = _update_shim(settings.hosts[alias], settings, args, shim_path, built)
            say(f"{OK if ok else BAD} {alias}: {detail}")
            if ok:
                by.setdefault("current", []).append(alias)
            else:
                failed += 1
        if failed:
            say("   Retry the ones that failed with:  safereach doctor --fix")
    if by.get("unknown"):
        say(
            f"{WARN} newer shim than this version on: {', '.join(by['unknown'])} — left "
            "alone; install a newer safereach instead"
        )
    if by.get("none"):
        say(f"{WARN} no shim answered on: {', '.join(by['none'])} — run `safereach doctor`")
    if by.get("unreachable"):
        say(f"   could not check: {'; '.join(by['unreachable'])}")
    if by.get("current") and len(by["current"]) == len(states):
        say(f"{OK} every host runs shim {expected}")
    elif by.get("current"):
        say(f"{OK} up to date: {', '.join(by['current'])}")
    return failed


# --------------------------------------------------------------------------------------
# discover
# --------------------------------------------------------------------------------------

DISCOVER_HEADER = """\
# Written by `safereach discover`.
#
# Each host resolves through your existing ~/.ssh/config — hostname, user, port and
# IdentityFile all come from OpenSSH itself, so anything you can already `ssh` to works
# here with no further setup.
#
# SECURITY MODE: client-only.
#   These hosts reuse your own SSH credentials, which means your own account and usually
#   your own privileges. There is no safereach-shim and no unprivileged diag user, so the
#   command allowlist running on THIS machine is the only thing standing between the
#   agent and that account. That is a reasonable trade for a lab box or a VPS you own.
#   It is weaker than the hardened path.
#
#   To harden a host — dedicated unprivileged account, plus a remote validator behind an
#   SSH forced command that the agent cannot reach or bypass:
#       safereach enroll <alias> --hardened
#   which replaces that host's entry below with the hardened connection.
"""


def cmd_discover(args: argparse.Namespace) -> int:
    from . import discovery

    aliases = args.hosts or None
    candidates = aliases if aliases is not None else discovery.candidate_aliases()

    if not candidates:
        say(f"{WARN} no Host entries found in ~/.ssh/config")
        say("   Add the servers you use to ~/.ssh/config, or name them explicitly:")
        say("     safereach discover myserver otherserver")
        return 1

    if not args.no_probe:
        say("(using BatchMode, so nothing will prompt for a password)")
    busy(f"Probing {len(candidates)} host(s) from ~/.ssh/config", total=len(candidates))
    found = discovery.discover(
        aliases=candidates, probe=not args.no_probe, timeout=args.timeout, each=console.tick
    )

    usable = []
    table = status_table("", "Alias", "Target", "Result")
    for host in found:
        status = {
            "ok": "ok",
            "unknown": "skip",
            "auth-failed": "warn",
            "unknown-host-key": "warn",
            "unreachable": "warn",
            "error": "bad",
        }.get(host.status, "bad")
        where = f"{host.user}@{host.hostname}" if host.hostname else "?"
        table.add_row(
            status_mark(status),
            f"[host]{host.alias}[/host]",
            f"[muted]{where}[/muted]",
            host.detail,
        )
        if host.usable or args.no_probe:
            usable.append(host)
    console.print(table)

    if not usable:
        say(f"\n{WARN} nothing usable found.")
        say("   Hosts needing a password are skipped — this tool only uses key auth.")
        say("   For an unknown host key, run: ssh-keyscan -H <host> >> ~/.ssh/known_hosts")
        return 1

    default_allow = DEFAULT_ALLOW

    lines = [
        DISCOVER_HEADER,
        "defaults:",
        "  audit_log: ~/.local/state/safereach/audit.jsonl",
        "",
        "hosts:",
    ]
    for host in usable:
        lines += [
            f"  {host.alias}:",
            f"    ssh_config_host: {host.alias}",
            f'    description: "{host.user}@{host.hostname}"',
            "    require_shim: false        # client-only mode; see header",
            f"    allow: [{', '.join(default_allow)}]",
            "    curl_targets: [localhost, 127.0.0.1]",
            "",
        ]
    body = "\n".join(lines)

    dest = Path(args.out).expanduser() if args.out else DEFAULT_CONFIG_PATH
    if args.dry_run:
        say(f"\n--- would write {dest} ---")
        say(body)
        return 0
    if dest.exists() and not args.force:
        say(f"\n{WARN} {dest} exists. Re-run with --force to overwrite, or --dry-run to preview.")
        return 1

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(body, encoding="utf-8")
    dest.chmod(0o600)

    say(f"\n{OK} wrote {dest} with {len(usable)} host(s)")
    say(f"{WARN} security mode: client-only — see the header of that file for what that means")
    say("\nNext:")
    say("   safereach doctor")
    say("   safereach install")
    return 0


# --------------------------------------------------------------------------------------
# enroll — the default path
# --------------------------------------------------------------------------------------

#: Privileged reads the shim may perform, selected by NAME.
#:
#: The agent sends "dmesg-recent" and nothing else — there is no argument surface here at
#: all. This is why `sudo` is not in commands.yaml: if the agent could pass arguments to
#: sudo, the allowlist would be decorative. Each entry is a fully-specified invocation.
#: Read-only commands permitted inside a container via `docker exec`. Kept narrow and
#: separate from the host allowlist: `deny_paths` still applies, so `cat /app/.env` is
#: refused in the container exactly as it is on the host.
EXEC_INNER_ALLOW = ["cat", "tail", "head", "ls", "stat", "ps", "df", "grep"]

#: Bare binary names, on purpose. The shim resolves them on its fixed PATH and sudo
#: resolves them on secure_path; the sudoers entry written at enrolment carries the
#: absolute path `command -v` found on THAT host, so /bin/dmesg and /usr/bin/dmesg
#: hosts both match and the two files cannot disagree.
ELEVATED_RECIPES: dict[str, list[str]] = {
    "dmesg-recent": ["sudo", "-n", "dmesg", "--level=err,crit,alert,emerg", "--ctime"],
    "dmesg-all": ["sudo", "-n", "dmesg", "--ctime"],
}

#: Pinned by digest, not tag. This container holds the Docker socket, which is root on
#: the host; pulling `latest` onto a production box would be a standing supply-chain
#: exposure on the one component that has that power. Bump deliberately.
#: tecnativa/docker-socket-proxy v0.5.0, multi-arch manifest.
DOCKER_PROXY_IMAGE = (
    "tecnativa/docker-socket-proxy@sha256:"
    "1f5038b54f06c3e18422902cf00ba21803d1c97805aae032e5e6673d532d3459"
)
DOCKER_PROXY_SOCKET = "/run/safereach/docker.sock"


#: The default set written both into hosts.yaml and into each host's own policy file.
#: These must not drift: an empty `allow` on the remote is read as "allow nothing", so a
#: host enrolled before any hosts.yaml existed refused every command.
DEFAULT_ALLOW = [
    "journalctl",
    "systemctl",
    "dmesg",
    "df",
    "du",
    "free",
    "uptime",
    "ps",
    "ss",
    "ip",
    "tail",
    "head",
    "grep",
    "zgrep",
    "stat",
    "ls",
    "docker",
    "curl",
    "nproc",
    "lscpu",
    "lsblk",
    "vmstat",
    "iostat",
    "nvidia-smi",
    "hostnamectl",
    "getent",
]


KEY_DIR = DEFAULT_CONFIG_PATH.parent / "keys"
KEY_PATH = KEY_DIR / "id_ed25519_safereach"

#: Comment written on the authorized_keys entry. Human-readable only.
KEY_COMMENT = "safereach-enrolled"

#: Comments used by earlier versions. Kept so their entries can still be found and
#: replaced rather than silently duplicated.
LEGACY_KEY_COMMENTS = ("ssh-diag-mcp-enrolled",)


def _authorized_key_markers() -> list[str]:
    """Strings that identify our entry in a remote authorized_keys file.

    The **key material** comes first, and is the one that matters. Identifying our line by
    its comment looked fine until the project was renamed: the comment is baked into the
    keypair at generation time, so a key generated before the rename still carried the old
    one. `grep -v safereach-enrolled` then matched nothing — re-enrolment appended a
    duplicate, and a revoke would have found nothing to remove and reported success.

    The base64 key material cannot drift like that. It *is* the identity of the grant, and
    it is what sshd matches on. The comments are kept only as a fallback for entries whose
    private key we no longer hold.
    """
    markers: list[str] = []
    pub = Path(str(KEY_PATH) + ".pub")
    if pub.is_file():
        parts = pub.read_text(encoding="utf-8").split()
        if len(parts) >= 2:
            markers.append(parts[1])  # the base64 blob, not the type or comment
    markers.append(KEY_COMMENT)
    markers.extend(LEGACY_KEY_COMMENTS)
    return markers


#: The protected-path list is compiled into the shim (`validator.BUILTIN_DENY_PATHS`).
#: It is written into the host policy as well only so an operator reading that file
#: sees what is in force; the shim unions the two and can never end up with less.
DEFAULT_DENY_PATHS = list(BUILTIN_DENY_PATHS)

#: Where enrolment looks for .env files to learn variable names from.
ENV_SCAN_ROOTS = ["/opt", "/srv", "/var/www", "/etc"]

ENV_KEY_SCRIPT = r"""set -eu
# Emit only the variable NAMES, never a value. `cut -d= -f1` truncates at the first '='
# so no part of any secret can reach stdout even if a name is malformed.
for root in {roots}; do
    [ -d "$root" ] || continue
    find "$root" -maxdepth 4 -type f \( -name '.env' -o -name '.env.*' -o -name '*.env' \) 2>/dev/null
done | head -50 | while read -r f; do
    grep -hoE '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=' "$f" 2>/dev/null \
      | sed -E 's/^[[:space:]]*(export[[:space:]]+)?//; s/=$//'
done | sort -u | head -400
"""


ENV_VALUE_SCRIPT = r"""set -eu
# Emits HMAC digests of secret VALUES — never a value itself. The hashing happens here,
# as root on the host where the values already live, so the diag account ends up holding
# hashes of secrets it cannot read. The key is embedded here (hex, so no quoting) rather
# than passed as an argument that sudo would write to the journal.
KEY="{key}"
for root in {roots}; do
    [ -d "$root" ] || continue
    find "$root" -maxdepth 4 -type f \( -name '.env' -o -name '.env.*' -o -name '*.env' \) 2>/dev/null
done | head -50 | while read -r f; do
    sed -nE 's/^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=(.*)$/\2/p' "$f" 2>/dev/null
done | sed -E 's/^"(.*)"$/\1/; s/^'"'"'(.*)'"'"'$/\1/' | sort -u | while IFS= read -r v; do
    [ -n "$v" ] || continue
    printf '%s' "$v" | openssl dgst -sha256 -hmac "$KEY" -r 2>/dev/null | cut -c1-32
done | sort -u | head -500
"""


def _discover_env_digests(alias: str, key: str) -> list[str]:
    """HMAC digests of the host's secret values. Values never leave the host.

    Requires `openssl`, which is present on any host running TLS. A host without it
    simply gets Layers 1 and 2 — the feature degrades rather than failing enrolment.
    """
    # The key travels INSIDE the script on stdin, never as an argument: sudo logs its
    # command line to the journal, which the diag account can read with journalctl.
    proc = sudo.run(
        [*ssh_command(), "-o", "BatchMode=yes", alias],
        "bash -s",
        ENV_VALUE_SCRIPT.format(roots=" ".join(ENV_SCAN_ROOTS), key=key),
    )
    if proc.returncode != 0:
        return []
    return sorted({d.strip() for d in proc.stdout.split() if len(d.strip()) == 32})


def _discover_env_keys(alias: str) -> list[str]:
    """Learn which variable names this host treats as configuration.

    Names, never values. A name is not a secret, so it is safe to keep in the host's
    policy file and in the audit trail — but knowing the names is what lets the shim mask
    `SALT=`, `NEXTAUTH_SECRET=` or `SMTP_USER=` wherever they surface, including in logs
    and `systemctl show` output that the generic "looks like a password" patterns miss.
    """
    proc = sudo.run(
        [*ssh_command(), "-o", "BatchMode=yes", alias],
        "bash -s",
        ENV_KEY_SCRIPT.format(roots=" ".join(ENV_SCAN_ROOTS)),
    )
    if proc.returncode != 0:
        return []
    keys = [k.strip() for k in proc.stdout.splitlines() if k.strip()]
    # Never mask these: they are not secrets and masking them makes output unreadable.
    boring = {"PATH", "HOME", "TZ", "LANG", "LC_ALL", "TERM", "SHELL", "PWD", "USER"}
    return sorted({k for k in keys if k not in boring})


HARDENED_SCRIPT = r"""set -eu
DIAG_USER="{diag_user}"

# --- account -----------------------------------------------------------------------
# A system account with no login shell of its own worth having, no sudo, and crucially
# NOT in the docker group — that group is equivalent to root on the host, which is the
# whole reason Docker is reached through a read-only proxy instead.
if ! id -u "$DIAG_USER" >/dev/null 2>&1; then
    useradd -r -m -s /bin/bash "$DIAG_USER"
    echo "CREATED_USER=1"
fi

# systemd-journal is the single highest-value grant: without it journalctl returns only
# this account's own entries, which is nothing. adm covers /var/log/syslog and friends.
for grp in systemd-journal adm; do
    getent group "$grp" >/dev/null 2>&1 && usermod -aG "$grp" "$DIAG_USER"
done
# Belt and braces in case the account predates this script.
for grp in sudo docker wheel admin adm_root; do
    id -nG "$DIAG_USER" | tr ' ' '\n' | grep -qx "$grp" && gpasswd -d "$DIAG_USER" "$grp" >/dev/null 2>&1 || true
done
# adm is wanted; the loop above would have stripped it, so re-add.
getent group adm >/dev/null 2>&1 && usermod -aG adm "$DIAG_USER"

# --- shim, owned by root ------------------------------------------------------------
# In hardened mode the binary and its policy live outside the diag account entirely, so
# the account cannot rewrite what it is allowed to run even if it were compromised.
# The policy is readable by the diag GROUP only: it holds the HMAC key for the secret
# digests, and a world-readable copy lets any local user brute-force weak values.
UPLOAD_DIR="{upload_dir}"
install -o root -g root -m 0755 "$UPLOAD_DIR/safereach-shim" /usr/local/bin/safereach-shim
mkdir -p /etc/safereach
chmod 0755 /etc/safereach
install -o root -g "$DIAG_USER" -m 0640 "$UPLOAD_DIR/config.json" /etc/safereach/config.json
rm -rf "$UPLOAD_DIR"

# --- forced-command key -------------------------------------------------------------
HOME_DIR=$(getent passwd "$DIAG_USER" | cut -d: -f6)
mkdir -p "$HOME_DIR/.ssh"
touch "$HOME_DIR/.ssh/authorized_keys"
cp "$HOME_DIR/.ssh/authorized_keys" "$HOME_DIR/.ssh/.ak.new"
{strip}
cat >> "$HOME_DIR/.ssh/.ak.new" <<'DIAGKEY'
{authkey}
DIAGKEY
mv "$HOME_DIR/.ssh/.ak.new" "$HOME_DIR/.ssh/authorized_keys"
chown -R "$DIAG_USER":"$DIAG_USER" "$HOME_DIR/.ssh"
chmod 700 "$HOME_DIR/.ssh"; chmod 600 "$HOME_DIR/.ssh/authorized_keys"

# --- sudoers: only the enabled recipes, exact match, no wildcards --------------------
rm -f /etc/sudoers.d/safereach
{sudoers_block}

{sshd_match}

# Audit log. The account whose commands are recorded must not be able to erase the
# record, so the file is made append-only: with +a even its owner can only add to it,
# and clearing the flag needs CAP_LINUX_IMMUTABLE, which diag does not have.
# Clear +a first: a previous enrolment set it, and append-only blocks chown/chmod too,
# which made re-enrolment fail on its own hardening.
chattr -a /var/log/safereach.jsonl 2>/dev/null || true
touch /var/log/safereach.jsonl
chown "$DIAG_USER":root /var/log/safereach.jsonl
chmod 0640 /var/log/safereach.jsonl
if chattr +a /var/log/safereach.jsonl 2>/dev/null; then
    echo "AUDIT=append-only"
else
    echo "AUDIT=writable"   # unsupported filesystem; the log is tamperable
fi

echo "HOME=$HOME_DIR"
echo "GROUPS=$(id -nG "$DIAG_USER")"
echo "SHIM=$(/usr/local/bin/safereach-shim --version)"
"""

#: A daemon-level copy of the authorized_keys restrictions, plus a session cap. Written
#: as a drop-in so a mistake on the key line cannot re-enable forwarding or a TTY, and
#: so a 32-host fan-out cannot open more channels than the host agreed to. Validated
#: with `sshd -t` before it is kept, and only reloaded if the validation passes — a
#: broken sshd config on a production host is worse than a missing hardening.
SSHD_MATCH_SNIPPET = r"""# --- sshd: daemon-level restrictions for the diag account ---------------------------
SSHD_MATCH="skipped"
if [ -d /etc/ssh/sshd_config.d ] && grep -qsE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    cat > /etc/ssh/sshd_config.d/zz-safereach-diag.conf <<SSHDMATCH
# Written by safereach enroll --hardened. Match blocks must come last; zz- sorts last.
Match User $DIAG_USER
    MaxSessions 4
    AllowTcpForwarding no
    AllowAgentForwarding no
    PermitTTY no
    X11Forwarding no
    PasswordAuthentication no
    PermitUserRc no
SSHDMATCH
    chmod 0644 /etc/ssh/sshd_config.d/zz-safereach-diag.conf
    if sshd -t 2>/dev/null && sshd -T -C "user=$DIAG_USER" 2>/dev/null | grep -qi '^permittty no'; then
        (systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null) && SSHD_MATCH="present" || SSHD_MATCH="written-not-reloaded"
    else
        rm -f /etc/ssh/sshd_config.d/zz-safereach-diag.conf
        SSHD_MATCH="invalid-removed"
    fi
fi
echo "SSHD_MATCH=$SSHD_MATCH"
"""

DOCKER_PROXY_SCRIPT = r"""set -eu
# Read-only Docker API. The diag account is deliberately NOT in the docker group, so
# this proxy is its only route to container data — and the proxy refuses every mutating
# call at the API level, independent of our parser.
#
# It listens on a UNIX SOCKET readable by the diag group only, not on a TCP port. A port
# on loopback is reachable by every local user and by curl; a socket with mode 0660 is
# reachable by `docker` running as diag and by nothing else the agent can invoke
# (`curl --unix-socket` is a denied flag, compiled into the shim).
if ! command -v docker >/dev/null 2>&1; then echo "NO_DOCKER=1"; exit 0; fi
DIAG_USER="{diag_user}"
IMAGE="{image}"
SOCK="{socket}"
SOCK_DIR="$(dirname "$SOCK")"
# The socket is group-owned by the diag account, so it has to exist first. Same
# idempotent useradd the hardened script runs; whichever runs first creates it.
id -u "$DIAG_USER" >/dev/null 2>&1 || useradd -r -m -s /bin/bash "$DIAG_USER"
DIAG_GID="$(getent group "$DIAG_USER" | cut -d: -f3)"

docker rm -f safereach-docker-proxy >/dev/null 2>&1 || true
docker pull -q "$IMAGE" >/dev/null 2>&1 || true

MODE="tcp"
mkdir -p "$SOCK_DIR" /etc/safereach
chown root:"$DIAG_USER" "$SOCK_DIR"; chmod 0750 "$SOCK_DIR"
# Recreate the socket directory after a reboot, with the same ownership.
mkdir -p /etc/tmpfiles.d
printf 'd %s 0750 root %s -\n' "$SOCK_DIR" "$DIAG_USER" > /etc/tmpfiles.d/safereach.conf

# The image renders its haproxy.cfg from a template and takes the bind address from
# BIND_CONFIG, so the socket needs no config surgery. haproxy creates the socket with
# the mode and ownership given here before it serves anything.
rm -f "$SOCK"
if docker run -d --name safereach-docker-proxy --restart unless-stopped \
    -e BIND_CONFIG="unix@$SOCK mode 660 uid 0 gid $DIAG_GID" \
    -e CONTAINERS=1 -e IMAGES=1 -e NETWORKS=1 -e VOLUMES=1 -e INFO=1 -e VERSION=1 \
    -e POST={post} -e EXEC={exec_flag} -e BUILD=0 -e COMMIT=0 -e CONFIGS=0 -e SECRETS=0 \
    -e SERVICES=0 -e SWARM=0 -e SYSTEM=1 -e TASKS=0 -e NODES=0 -e PLUGINS=0 \
    -v /var/run/docker.sock:/var/run/docker.sock:ro \
    -v "$SOCK_DIR":"$SOCK_DIR" \
    "$IMAGE" >/dev/null 2>&1; then
    sleep 2
    # Verified before it is trusted: the socket exists with the intended mode and the
    # daemon answers through it. Anything else is torn down and replaced by TCP.
    if [ -S "$SOCK" ] && [ "$(stat -c %a "$SOCK")" = "660" ] \
       && DOCKER_HOST="unix://$SOCK" docker version >/dev/null 2>&1; then
        MODE="unix"
    else
        docker rm -f safereach-docker-proxy >/dev/null 2>&1 || true
    fi
fi

if [ "$MODE" = "tcp" ]; then
    docker run -d --name safereach-docker-proxy --restart unless-stopped \
        -p 127.0.0.1:{proxy_port}:2375 \
        -e CONTAINERS=1 -e IMAGES=1 -e NETWORKS=1 -e VOLUMES=1 -e INFO=1 -e VERSION=1 \
        -e POST={post} -e EXEC={exec_flag} -e BUILD=0 -e COMMIT=0 -e CONFIGS=0 -e SECRETS=0 \
        -e SERVICES=0 -e SWARM=0 -e SYSTEM=1 -e TASKS=0 -e NODES=0 -e PLUGINS=0 \
        -v /var/run/docker.sock:/var/run/docker.sock:ro \
        "$IMAGE" >/dev/null
    sleep 2
    # Second best: keep the port, but let only the diag account connect to it.
    if command -v iptables >/dev/null 2>&1; then
        iptables -D OUTPUT -o lo -p tcp --dport {proxy_port} -m owner ! --uid-owner "$DIAG_USER" -j REJECT 2>/dev/null || true
        iptables -I OUTPUT -o lo -p tcp --dport {proxy_port} -m owner ! --uid-owner "$DIAG_USER" -j REJECT 2>/dev/null \
            && MODE="tcp-owner-filtered" || true
    fi
fi

echo "PROXY_STATUS=$(docker inspect -f '{{{{.State.Status}}}}' safereach-docker-proxy 2>/dev/null || echo missing)"
echo "PROXY_MODE=$MODE"
if [ "$MODE" = "unix" ]; then echo "DOCKER_HOST=unix://$SOCK"; else echo "DOCKER_HOST=tcp://127.0.0.1:{proxy_port}"; fi
"""


#: Runs as the ADMIN account after a hardened enrolment, no sudo. Takes out the
#: plain-mode access a host may still have from an earlier `enroll` without --hardened:
#: our forced-command key line in this account's authorized_keys, and the user-local shim
#: and policy. Left in place, that shim finds the new root-owned /etc/safereach policy
#: first, cannot read it, and refuses every command for any agent still connecting as
#: this account. Every other authorized_keys line is left byte for byte. Reports counts.
PLAIN_CLEANUP_SCRIPT = r"""set -eu
KEYS=0
AK="$HOME/.ssh/authorized_keys"
if [ -f "$AK" ]; then
    cp "$AK" "$HOME/.ssh/.ak.new"
{strip}
    before=$(wc -l < "$AK"); after=$(wc -l < "$HOME/.ssh/.ak.new")
    if [ "$before" -ne "$after" ]; then
        chmod 600 "$HOME/.ssh/.ak.new"
        mv "$HOME/.ssh/.ak.new" "$AK"
        KEYS=$((before - after))
    else
        rm -f "$HOME/.ssh/.ak.new"
    fi
fi
SHIM=absent
if [ -e "$HOME/.local/bin/safereach-shim" ]; then rm -f "$HOME/.local/bin/safereach-shim"; SHIM=removed; fi
POLICY=absent
if [ -d "$HOME/.config/safereach-shim" ]; then rm -rf "$HOME/.config/safereach-shim"; POLICY=removed; fi
echo "PLAIN_KEYS=$KEYS"
echo "PLAIN_SHIM=$SHIM"
echo "PLAIN_POLICY=$POLICY"
"""


def _remove_plain_access(alias: str, admin_argv: list[str]) -> bool:
    """Take out plain-mode access from the admin account; say what was there. Never fatal."""
    busy(f"{alias}: removing any old plain-mode access")
    script = PLAIN_CLEANUP_SCRIPT.format(strip=_strip_markers_sh('"$HOME/.ssh/.ak.new"'))
    run = subprocess.run(
        [*admin_argv, "bash -s"], input=script, capture_output=True, text=True, check=False
    )
    info = dict(line.split("=", 1) for line in run.stdout.splitlines() if "=" in line)
    if run.returncode != 0 or "PLAIN_KEYS" not in info:
        say(
            f"{WARN} {alias}: could not check for old plain-mode access "
            f"({(run.stderr or run.stdout).strip()[-160:]}); if this host was enrolled "
            f"without --hardened before, run `safereach unenroll {alias} --plain-only --yes`"
        )
        return False
    removed = []
    if info.get("PLAIN_KEYS", "0") != "0":
        removed.append(f"{info['PLAIN_KEYS']} key line(s)")
    if info.get("PLAIN_SHIM") == "removed":
        removed.append("~/.local/bin/safereach-shim")
    if info.get("PLAIN_POLICY") == "removed":
        removed.append("~/.config/safereach-shim/")
    if removed:
        say(
            f"{OK} {alias}: removed the old plain-mode access from your account "
            f"({', '.join(removed)}); the diag account is now the only way in. "
            "Restart agents that still connect the old way."
        )
    return True


ENROLL_SCRIPT = r"""set -eu
mkdir -p "$HOME/.local/bin" "$HOME/.config/safereach-shim" "$HOME/.ssh"
chmod 700 "$HOME/.ssh"

command -v python3 >/dev/null 2>&1 || {{ echo "python3 not found on this host" >&2; exit 1; }}

UPLOAD_DIR="{upload_dir}"
install -m 0755 "$UPLOAD_DIR/safereach-shim" "$HOME/.local/bin/safereach-shim"
install -m 0600 "$UPLOAD_DIR/config.json" "$HOME/.config/safereach-shim/config.json"
rm -rf "$UPLOAD_DIR"

touch "$HOME/.ssh/authorized_keys"
# Replace only our own previous entry. Every other key in this file is left byte for
# byte alone — including the one being used to run this script.
cp "$HOME/.ssh/authorized_keys" "$HOME/.ssh/.ak.new"
{strip}
cat >> "$HOME/.ssh/.ak.new" <<'DIAGKEY'
{authkey}
DIAGKEY
mv "$HOME/.ssh/.ak.new" "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"

echo "HOME=$HOME"
echo "SHIM=$("$HOME/.local/bin/safereach-shim" --version)"
"""


def _config_path(args: argparse.Namespace) -> Path:
    """The hosts.yaml a command writes: --config, then $SAFEREACH_CONFIG, then the default."""
    if getattr(args, "config", None):
        return Path(args.config).expanduser()
    env = os.environ.get("SAFEREACH_CONFIG")
    return Path(env).expanduser() if env else DEFAULT_CONFIG_PATH


def _yaml_key(name: str) -> str:
    """An alias the agent can address. `user@host` is not usable as one."""
    return name.split("@")[-1]


def _strip_markers_sh(target: str) -> str:
    """Shell that removes every line matching any of our markers, in place."""
    lines = []
    for marker in _authorized_key_markers():
        safe = marker.replace("'", "'\\''")
        lines.append(
            f"grep -vF '{safe}' {target} > {target}.tmp 2>/dev/null || true\n"
            f"mv {target}.tmp {target}"
        )
    return "\n".join(lines)


def _ensure_local_key() -> Path:
    """A dedicated keypair for the agent, generated once and never reused elsewhere."""
    if KEY_PATH.is_file():
        return KEY_PATH
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    KEY_DIR.chmod(0o700)
    proc = subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f", str(KEY_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ssh-keygen failed: {proc.stderr.strip()}")
    KEY_PATH.chmod(0o600)
    say(f"{OK} generated {KEY_PATH}")
    return KEY_PATH


#: The oldest python3 the shim starts on: `from __future__ import annotations` is 3.7.
MIN_HOST_PYTHON = (3, 7)
PYTHON_MARK = "SAFEREACH_PYTHON="
#: Runs on any Python 3 (and 2), or it could not report the versions it exists to refuse.
PYTHON_PROBE = (
    "python3 -c 'import sys; "
    f'sys.stdout.write("{PYTHON_MARK}%d.%d.%d\\n" % sys.version_info[:3])\''
)
#: The hardened shim runs as the diag account, which has none of the operator's own PATH.
SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin"


def _host_python_ok(alias: str, ssh_argv: list[str], *, system: bool = False) -> bool:
    """Whether the host's python3 can run the shim. Asked before anything is changed there.

    Without this, enrolment on RHEL 8 (python3 is 3.6) installed the shim and the key line
    and only then failed, on a SyntaxError. Anything but a clear yes is a no: a host that
    cannot answer this cannot run the shim either.
    """
    need = ".".join(map(str, MIN_HOST_PYTHON))
    command = f"env PATH={SYSTEM_PATH} {PYTHON_PROBE}" if system else PYTHON_PROBE
    doing = f"{alias}: connecting and checking the host's Python version"
    if "BatchMode=yes" in ssh_argv:
        busy(doing)
    else:
        say(f"   {doing}…")  # ssh may ask for a password here: nothing may draw over that
    try:
        proc = subprocess.run(
            [*ssh_argv, command],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except subprocess.TimeoutExpired:
        say(f"{BAD} {alias}: no answer within 60s. Nothing was changed on the host.")
        return False
    # Searched for, not taken as the whole output: a shell startup file may print too.
    found = re.search(rf"{PYTHON_MARK}(\d+)\.(\d+)\.(\d+)", proc.stdout)
    if found:
        version = tuple(map(int, found.groups()))
        if version[:2] >= MIN_HOST_PYTHON:
            return True
        say(
            f"{BAD} {alias}: python3 on this host is {'.'.join(found.groups())}, and SafeReach "
            f"needs {need} or newer there. Nothing was changed on the host."
        )
    elif proc.returncode == 255:  # ssh's own failures, as opposed to the command's
        detail = (proc.stderr or "").strip().splitlines()[-1:] or ["ssh failed"]
        say(f"{BAD} {alias}: cannot connect ({escape(detail[0])})")
        return False
    elif proc.returncode == 127:
        say(
            f"{BAD} {alias}: python3 not found on this host, and SafeReach needs {need} or "
            "newer there. Nothing was changed on the host."
        )
    else:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:] or ["no output"]
        say(
            f"{BAD} {alias}: could not read the host's Python version "
            f"({escape(detail[0][-160:])}). Nothing was changed on the host."
        )
        return False
    say("   Install a newer Python 3 and make it the default `python3`. On RHEL, Rocky or Alma 8:")
    say("     sudo dnf install -y python39")
    say("     sudo alternatives --set python3 /usr/bin/python3.9")
    say("   The second line changes python3 for every user, so check what else uses it first.")
    return False


def _remote_tmpdir(ssh_argv: list[str]) -> str | None:
    """A fresh private directory on the host for this enrolment's uploads.

    Fixed names under /tmp are a race and a symlink target for any other local user;
    `mktemp -d` is neither. Returns the path, or None if the host could not make one.
    """
    proc = subprocess.run(
        [*ssh_argv, "mktemp -d /tmp/safereach.XXXXXX"],
        capture_output=True,
        text=True,
        check=False,
    )
    path = proc.stdout.strip()
    if proc.returncode != 0 or not path.startswith("/tmp/safereach."):
        return None
    return path


def _upload(
    scp_argv: list[str], target: str, shim: Path, conf: Path, upload_dir: str
) -> str | None:
    """Copy the shim and policy into `upload_dir` on the host. Returns an error or None."""
    for src, name in ((shim, "safereach-shim"), (conf, "config.json")):
        up = subprocess.run(
            [*scp_argv, str(src), f"{target}:{upload_dir}/{name}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if up.returncode != 0:
            return up.stderr.strip()
    return None


def _existing_host(settings: Settings | None, alias: str) -> HostConfig | None:
    """The hosts.yaml entry for ``alias``, so re-enrolling keeps what it records.

    Matched by key or by ``ssh_config_host``: a host enrolled as `web-1` and then renamed
    `app` is still the same machine when `enroll web-1` runs again.
    """
    if settings is None:
        return None
    for key, host in settings.hosts.items():
        if alias in (key, host.ssh_config_host):
            return host
    return None


def _existing_log_paths(settings: Settings | None, alias: str) -> list[str]:
    host = _existing_host(settings, alias)
    return list(host.log_paths) if host else []


#: What a first enrolment permits: ports 80 and 443 on the host itself.
DEFAULT_CURL_TARGETS = ("localhost", "127.0.0.1")


def _existing_curl_targets(settings: Settings | None, alias: str) -> list[str]:
    """The host's curl targets, for both its policy and its hosts.yaml entry.

    Both must come from here. Re-enrolling used to write the operator's list to the host
    but the default to hosts.yaml, and matched by name only, so a renamed host lost it
    on both sides.
    """
    host = _existing_host(settings, alias)
    return list(host.curl_targets) if host else list(DEFAULT_CURL_TARGETS)


def _existing_allow(settings: Settings | None, alias: str) -> list[str]:
    """The tools the agent may run on the host, for its policy and its hosts.yaml entry.

    Both from here, as for curl targets: re-enrolling sent the operator's list to the host
    and wrote the default to hosts.yaml, so a tool added by hand (`kubectl`) was refused
    by this side from then on.
    """
    host = _existing_host(settings, alias)
    return list(host.allow) if host and host.allow else list(DEFAULT_ALLOW)


def _allow_line(tools: list[str]) -> str:
    return f"    allow: [{', '.join(tools)}]"


def _choose_log_sources(
    alias: str,
    ssh_argv: list[str],
    existing: dict[str, dict[str, str]],
    args: argparse.Namespace,
    *,
    sudo: bool,
) -> dict[str, dict[str, str]]:
    """Scan the host for log locations and let the operator pick; return the chosen set.

    Never fatal: a host where the scan cannot run (no python3, no sudo for a hardened
    scan) keeps the sources it already had plus any `--log-source`, with a warning.
    """
    if args.no_discover:
        return dict(existing)
    busy(f"{alias}: looking for log files, services and containers")
    code, facts, err = logsources.run_hostlogs(
        ssh_argv, "discover", logsources.discovery_params(), sudo=sudo
    )
    if code != 0 or not facts or "dirs" not in facts:
        say(
            f"{WARN} {alias}: log scan did not run ({(err or f'exit {code}')[-120:]}); "
            "keeping configured sources"
        )
        return dict(existing)
    candidates, skipped = logsources.build_candidates(facts, existing)
    hint = logsources.access_hint(alias, facts)
    if hint:
        say(f"{WARN} {hint}")
    if args.accept_detected:
        for c in candidates:
            c.selected = True
    interactive = sys.stdin.isatty() and not args.no_prompt and not args.accept_detected
    if interactive:
        return logsources.choose(
            alias, candidates, skipped, ask=lambda q: _ask(q), show=lambda s: say(s)
        )
    say(logsources.render_checklist(alias, candidates, skipped))
    return {c.name: c.spec for c in candidates if c.selected}


def _apply_log_policy(
    alias: str,
    ssh_argv: list[str],
    sources: dict[str, dict[str, str]],
    log_paths: list[str],
    group: str | None = None,
) -> bool:
    """Write log policy into the host's own config and, when hardened, grant read access.

    Tries without sudo first; ``hostlogs`` answers NEED_ROOT when the policy is the
    root-owned one, and the same request is repeated under ``sudo -n``.
    """
    params: dict[str, Any] = {
        "log_sources": sources,
        "log_path_prefixes": log_paths,
        "deny": list(BUILTIN_DENY_PATHS),
    }
    if group:
        params["group"] = group
    busy(f"{alias}: updating the host's log policy")
    code, res, err = logsources.run_hostlogs(ssh_argv, "apply", params, sudo=False)
    if code == 3:
        code, res, err = logsources.run_hostlogs(ssh_argv, "apply", params, sudo=True)
    if code != 0 or not res or not res.get("ok"):
        detail = (res or {}).get("error") or err or f"exit {code}"
        say(f"{BAD} {alias}: could not update the host's log policy: {detail[-200:]}")
        return False
    acl = res.get("acl")
    if acl == "ok" and (res.get("granted") or res.get("revoked")):
        if res.get("granted"):
            say(f"{OK} {alias}: read access granted on {', '.join(res['granted'])}")
        if res.get("revoked"):
            say(f"{OK} {alias}: read access removed from {', '.join(res['revoked'])}")
    elif acl in ("setfacl-missing", "partial"):
        say(
            f"{WARN} {alias}: could not grant read access on every log directory ({acl}); "
            "install the `acl` package or grant the diag group read access by hand"
        )
    return True


def _host_policy_sources(
    alias: str, ssh_argv: list[str]
) -> tuple[dict[str, dict[str, str]], list[str]] | None:
    """``(log_sources, log_path_prefixes)`` from the host's own policy, or None.

    Tries as the connecting account (a plain host's policy is its own file), then under
    sudo for a hardened host's root-owned one. Never fatal: a host that cannot answer
    simply contributes nothing, and enrolment goes on with what hosts.yaml says.
    """
    code, res, _ = logsources.run_hostlogs(ssh_argv, "policy", {}, sudo=False)
    if code == 3:
        code, res, _ = logsources.run_hostlogs(ssh_argv, "policy", {}, sudo=True)
    if code != 0 or not res or not res.get("ok"):
        return None
    sources: dict[str, dict[str, str]] = {}
    for name, raw in (res.get("log_sources") or {}).items():
        try:
            sources[name] = check_log_source(name, raw)
        except (Rejected, TypeError, KeyError):
            continue
    paths: list[str] = []
    for p in res.get("log_path_prefixes") or []:
        try:
            paths.append(check_log_dir(p))
        except (Rejected, TypeError):
            continue
    return sources, paths


def _grant_log_access(alias: str, ssh_argv: list[str], conf: dict[str, Any], group: str) -> None:
    if any(s.get("kind") == "file" for s in (conf.get("log_sources") or {}).values()):
        _apply_log_policy(
            alias, ssh_argv, conf["log_sources"], conf.get("log_path_prefixes") or [], group
        )


def _ask(question: str) -> str:
    """One line from stdin, the question on stderr — stdout is never touched."""
    console.settle()
    print(question, end="", file=sys.stderr, flush=True)
    try:
        return input()
    except EOFError:
        return ""


def _enroll_log_paths(
    aliases: list[str], settings: Settings | None, requested: list[str]
) -> dict[str, list[str]]:
    """Per-host log directories: what hosts.yaml has, plus every `--log-path` given.

    Each one is checked here, before any host is touched, so a typo like `/opt/` fails
    the command instead of half-enrolling a fleet. The host re-checks on its side.
    """
    extra = [check_log_dir(p) for p in requested]
    out: dict[str, list[str]] = {}
    for alias in aliases:
        paths = _existing_log_paths(settings, alias)
        out[alias] = paths + [p for p in extra if p not in paths]
    return out


#: Asked before a plain enrolment: the account's HOME, and whether a root policy exists.
HOME_PROBE = 'echo "$HOME"; if [ -e /etc/safereach/config.json ]; then echo ROOT_POLICY; fi'
ROOT_POLICY_MARK = "ROOT_POLICY"


def root_policy_shadow_message(alias: str) -> str:
    """Why a plain enrolment cannot work on a host that has /etc/safereach/config.json.

    The shim reads /etc/safereach/config.json FIRST and only falls back to the account's
    own ~/.config/safereach-shim/config.json when it is absent. A leftover root policy
    (an earlier --hardened enrolment or `provision`) therefore silently replaces the one
    a plain enrolment writes: every log source is "not a log source on this host", or,
    when it is root:diag 0640, every command fails "cannot read ... Permission denied".
    """
    return (
        f"{BAD} {alias}: /etc/safereach/config.json exists on this host, and the shim reads it "
        "before the policy a plain enrolment writes, so this host's log sources and allowlist "
        "would be ignored. Either enrol it hardened, which uses that file: "
        f"`safereach enroll {alias} --hardened`; or, if nothing on this host uses hardened "
        f"mode any more, remove the leftover first: `ssh {alias} sudo rm /etc/safereach/config.json`"
    )


def _enroll_one(
    alias: str,
    shim: Path,
    expected: str,
    settings: Settings | None,
    elevated: list[str] | None = None,
    log_paths: list[str] | None = None,
    log_sources: dict[str, dict[str, str]] | None = None,
) -> dict | None:
    """Install the shim and a restricted key on one host, over existing SSH access."""
    elevated = elevated or []
    pub = Path(str(KEY_PATH) + ".pub").read_text(encoding="utf-8").strip()

    # `command=` is honoured from the user's own authorized_keys — no root anywhere in
    # this flow. That is the whole point: the forced command, which is the actual
    # security boundary, costs nothing to install.
    authkey = (
        'command="{shim}",no-pty,no-port-forwarding,no-agent-forwarding,'
        "no-X11-forwarding,no-user-rc {pub}"
    )

    # $HOME is not expanded inside command=, so the absolute path has to be resolved on
    # the host before the entry is written. One extra round trip, no guessing.
    busy(f"{alias}: checking the account it will run under")
    probe = subprocess.run(
        [*ssh_command(), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", alias, HOME_PROBE],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        say(f"{BAD} {alias}: cannot connect ({(probe.stderr or '').strip().splitlines()[-1:]})")
        return None
    probe_lines = probe.stdout.strip().splitlines()
    if ROOT_POLICY_MARK in probe_lines:
        say(root_policy_shadow_message(alias))
        return None
    remote_home = (probe_lines or [""])[0].strip()
    if not remote_home.startswith("/"):
        say(f"{BAD} {alias}: could not determine remote HOME")
        return None

    entry = authkey.format(shim=f"{remote_home}/.local/bin/safereach-shim", pub=pub)

    busy(f"{alias}: looking for secrets to mask in .env files (names and hashes only)")
    host_cfg = settings.hosts.get(alias) if settings else None
    conf = {
        "allow": _existing_allow(settings, alias),
        "curl_targets": _existing_curl_targets(settings, alias),
        "deny_paths": list(DEFAULT_DENY_PATHS),
        "secret_env_keys": _discover_env_keys(alias),
        "docker_host": host_cfg.docker_host if host_cfg else None,
        "command_timeout": 30,
        "max_output_bytes": 65536,
        "max_log_output_bytes": 131072,
        "log_path_prefixes": list(log_paths or []),
        "log_sources": dict(log_sources or {}),
        "elevated": {name: ELEVATED_RECIPES[name] for name in elevated},
    }

    # Layer 3 — digests of the host's secret VALUES, so a password that turns up bare in
    # an application log (no `KEY=`, no recognisable token shape) is still masked. Needs
    # passwordless sudo to read every .env; without it plain mode keeps layers 1 and 2,
    # as before. The key sits in a 0600 policy owned by this same account, which can
    # already read the .env files the digests came from, so it exposes nothing new.
    digest_key = secrets.token_hex(32)
    digests = _discover_env_digests(alias, digest_key)
    if digests:
        conf["digest_key"] = digest_key
        conf["secret_digests"] = digests
        say(f"   {alias}: {len(digests)} secret value digests (values never left the host)")

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        fh.write(json.dumps(conf, indent=2))
        conf_path = Path(fh.name)

    try:
        busy(f"{alias}: uploading the shim and its policy")
        upload_dir = _remote_tmpdir([*ssh_command(), "-o", "BatchMode=yes", alias])
        if upload_dir is None:
            say(f"{BAD} {alias}: could not create a temporary directory on the host")
            return None
        failure = _upload(
            [*scp_command(), "-q", "-o", "BatchMode=yes"], alias, shim, conf_path, upload_dir
        )
        if failure:
            say(f"{BAD} {alias}: upload failed: {failure}")
            return None

        script = ENROLL_SCRIPT.format(
            strip=_strip_markers_sh('"$HOME/.ssh/.ak.new"'), authkey=entry, upload_dir=upload_dir
        )
        busy(f"{alias}: installing the shim and the restricted key")
        run = subprocess.run(
            [*ssh_command(), "-o", "BatchMode=yes", alias, "bash -s"],
            input=script,
            capture_output=True,
            text=True,
            check=False,
        )
        if run.returncode != 0:
            say(f"{BAD} {alias}: setup failed: {(run.stderr or run.stdout).strip()}")
            return None
    finally:
        conf_path.unlink(missing_ok=True)

    installed = ""
    for line in run.stdout.splitlines():
        if line.startswith("SHIM="):
            installed = line.split("=", 1)[1].strip()
    if installed != expected:
        say(f"{BAD} {alias}: installed shim reports {installed!r}, expected {expected!r}")
        return None

    from . import discovery

    resolved = discovery.resolve_alias(alias)

    # Verification must use ONLY the enrolled key.
    #
    # `-i key -o IdentitiesOnly=yes` is not enough: IdentitiesOnly restricts ssh to the
    # identities named on the command line *and in the config*, so a `Host` block with
    # its own IdentityFile still gets offered — and if that key is already authorised
    # (it is, that is how we reached this host) ssh authenticates with it instead and
    # hands back an unrestricted shell. The check then reports a failure against a key
    # it was never actually testing.
    #
    # `-F /dev/null` drops the config entirely, so ours is the only identity on offer.
    def restricted_ssh(command: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                "ssh",
                "-F",
                "/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                f"UserKnownHostsFile={Path('~/.ssh/known_hosts').expanduser()}",
                "-o",
                "StrictHostKeyChecking=yes",
                "-i",
                str(KEY_PATH),
                "-p",
                str(resolved.port),
                f"{resolved.user}@{resolved.hostname}",
                command,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    busy(f"{alias}: checking that the new key works and can run nothing else")
    verify = restricted_ssh("@ping")
    if verify.returncode != 0:
        say(f"{BAD} {alias}: enrolled key does not work: {(verify.stderr or '').strip()}")
        return None

    # The check that actually matters: if sshd is not enforcing `command=`, this
    # succeeds, and the host must not be recorded as enrolled.
    escape = restricted_ssh("rm -rf /tmp/.safereach-escape-probe")
    if escape.returncode == 0:
        say(f"{BAD} {alias}: SECURITY — the forced command is not being enforced. Not enrolling.")
        return None

    say(f"{OK} {alias}: shim {installed}, restricted key verified, escape refused")
    return {
        "alias": alias,
        "hostname": resolved.hostname,
        "user": resolved.user,
        "port": resolved.port,
        "description": f"{resolved.user}@{resolved.hostname}" if resolved.hostname else alias,
    }


def _sudoers_block(elevated: list[str]) -> str:
    """Exactly the enabled recipes, spelled out in full.

    Sudoers wildcard matching is easy to get subtly wrong, so every entry is a literal
    command line with no `*`. An account with `NOPASSWD: ALL` gives a shim bug the run of
    the machine; this gives it two specific reads.
    """
    if not elevated:
        return 'echo "SUDOERS=none"'
    lines = []
    binaries: list[str] = []
    for name in elevated:
        argv = ELEVATED_RECIPES[name]
        # drop the leading sudo -n; sudoers describes what may be run *via* sudo. The
        # binary is a placeholder resolved with `command -v` on the host below, because
        # sudoers needs an absolute path and hosts disagree about where dmesg lives.
        binary, rest = argv[2], argv[3:]
        if binary not in binaries:
            binaries.append(binary)
        cmd = " ".join([f"{{BIN:{binary}}}", *(a.replace(",", r"\,") for a in rest)])
        lines.append(f"{{DIAG}} ALL=(root) NOPASSWD: {cmd}")
    body = "\n".join(lines)
    resolve = "".join(
        f'BIN_{i}="$(command -v {b} || true)"; [ -n "$BIN_{i}" ] || '
        f'{{ echo "SUDOERS=missing-{b}"; exit 1; }}\n'
        for i, b in enumerate(binaries)
    )
    subs = "".join(f' | sed "s|{{BIN:{b}}}|$BIN_{i}|"' for i, b in enumerate(binaries))
    return (
        resolve + f'printf \'%s\\n\' "{body}" | sed "s/{{DIAG}}/$DIAG_USER/"{subs} '
        "> /etc/sudoers.d/safereach\n"
        "chmod 0440 /etc/sudoers.d/safereach\n"
        "visudo -cf /etc/sudoers.d/safereach >/dev/null || "
        "{ rm -f /etc/sudoers.d/safereach; echo 'SUDOERS=invalid'; exit 1; }\n"
        'echo "SUDOERS=ok"'
    )


def _enroll_hardened(
    alias: str,
    shim: Path,
    expected: str,
    diag_user: str,
    elevated: list[str],
    proxy_port: int,
    settings: Settings | None,
    allow_exec: bool = False,
    exec_containers: list[str] | None = None,
    exec_paths: list[str] | None = None,
    log_paths: list[str] | None = None,
    log_sources: dict[str, dict[str, str]] | None = None,
) -> dict | None:
    """Create a dedicated unprivileged account and enrol against that, not your own.

    This is the mode where the account itself is a control rather than a backstop: no
    sudo beyond the named recipes, no docker group, and a shim the account cannot
    rewrite because it and its policy are root-owned.
    """
    from . import discovery

    resolved = discovery.resolve_alias(alias)
    pub = Path(str(KEY_PATH) + ".pub").read_text(encoding="utf-8").strip()

    say(f"   {alias}: will create unprivileged user {diag_user!r} (needs sudo on the host)")

    proxy_ok = False
    if allow_exec:
        say(
            f"{WARN} {alias}: --allow-exec requires POST on the docker proxy, which also "
            "permits container create/start at the API level.\n"
            "        The command allowlist remains the control; the proxy no longer is."
        )
    proxy_docker_host: str | None = None
    busy(f"{alias}: setting up the read-only docker proxy, if docker is installed")
    proxy = sudo.run(
        # The script is delivered on stdin (after the sudo password, when one is held).
        [*ssh_command(), "-o", "BatchMode=yes", alias],
        "bash -s",
        DOCKER_PROXY_SCRIPT.format(
            proxy_port=proxy_port,
            post=1 if allow_exec else 0,
            exec_flag=1 if allow_exec else 0,
            diag_user=diag_user,
            image=DOCKER_PROXY_IMAGE,
            socket=DOCKER_PROXY_SOCKET,
        ),
    )
    proxy_info = dict(line.split("=", 1) for line in proxy.stdout.splitlines() if "=" in line)
    if proxy_info.get("PROXY_STATUS") == "running":
        proxy_ok = True
        proxy_docker_host = proxy_info.get("DOCKER_HOST")
        mode = proxy_info.get("PROXY_MODE", "?")
        if mode == "unix":
            say(f"   {alias}: read-only docker proxy on {DOCKER_PROXY_SOCKET} (diag group only)")
        elif mode == "tcp-owner-filtered":
            say(
                f"   {alias}: docker proxy on 127.0.0.1:{proxy_port}, iptables-limited to {diag_user}"
            )
        else:
            say(
                f"{WARN} {alias}: docker proxy on 127.0.0.1:{proxy_port} reachable by every "
                "local user (unix socket bind failed, no iptables); the shim still refuses curl to it"
            )
    elif "NO_DOCKER=1" in proxy.stdout:
        say(f"   {alias}: no docker installed, skipping proxy")
    else:
        say(f"{WARN} {alias}: docker proxy not started ({(proxy.stderr or '').strip()[:80]})")

    busy(f"{alias}: looking for secrets to mask in .env files (names and hashes only)")
    env_keys = _discover_env_keys(alias)
    if env_keys:
        say(f"   {alias}: learned {len(env_keys)} config variable names to mask (names only)")

    # A per-host HMAC key. Digests from one host are meaningless on another, and the key
    # is generated fresh rather than derived from anything guessable.
    digest_key = secrets.token_hex(32)
    digests = _discover_env_digests(alias, digest_key)
    if digests:
        say(f"   {alias}: {len(digests)} secret value digests (values never left the host)")

    host_cfg = settings.hosts.get(alias) if settings else None
    conf = {
        "allow": _existing_allow(settings, alias),
        "curl_targets": _existing_curl_targets(settings, alias),
        "deny_paths": list(DEFAULT_DENY_PATHS),
        "secret_env_keys": env_keys,
        "digest_key": digest_key,
        "secret_digests": digests,
        "allow_exec": bool(allow_exec),
        "exec_containers": list(exec_containers or []),
        "exec_path_prefixes": [p if p.endswith("/") else p + "/" for p in (exec_paths or [])],
        "exec_allow": sorted(EXEC_INNER_ALLOW),
        "docker_host": proxy_docker_host if proxy_ok else None,
        "env_allowlist": sorted(host_cfg.env_allowlist) if host_cfg else [],
        "command_timeout": 30,
        "max_output_bytes": 65536,
        "max_log_output_bytes": 131072,
        "log_path_prefixes": list(log_paths or []),
        "log_sources": dict(log_sources or {}),
        "elevated": {name: ELEVATED_RECIPES[name] for name in elevated},
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        fh.write(json.dumps(conf, indent=2))
        conf_path = Path(fh.name)
    try:
        busy(f"{alias}: uploading the shim and its policy")
        upload_dir = _remote_tmpdir([*ssh_command(), "-o", "BatchMode=yes", alias])
        if upload_dir is None:
            say(f"{BAD} {alias}: could not create a temporary directory on the host")
            return None
        failure = _upload(
            [*scp_command(), "-q", "-o", "BatchMode=yes"], alias, shim, conf_path, upload_dir
        )
        if failure:
            say(f"{BAD} {alias}: upload failed: {failure}")
            return None

        authkey = (
            'command="/usr/local/bin/safereach-shim",no-pty,no-port-forwarding,'
            f"no-agent-forwarding,no-X11-forwarding,no-user-rc {pub}"
        )
        script = HARDENED_SCRIPT.format(
            diag_user=diag_user,
            strip=_strip_markers_sh('"$HOME_DIR/.ssh/.ak.new"'),
            authkey=authkey,
            sudoers_block=_sudoers_block(elevated),
            sshd_match=SSHD_MATCH_SNIPPET,
            upload_dir=upload_dir,
        )
        busy(f"{alias}: installing the shim, the account and the restricted key")
        run = sudo.run([*ssh_command(), "-o", "BatchMode=yes", alias], "bash -s", script)
        if run.returncode != 0:
            say(f"{BAD} {alias}: hardened setup failed: {(run.stderr or run.stdout).strip()[:300]}")
            return None
    finally:
        conf_path.unlink(missing_ok=True)

    info = dict(line.split("=", 1) for line in run.stdout.splitlines() if "=" in line)
    if info.get("SHIM") != expected:
        say(f"{BAD} {alias}: installed shim {info.get('SHIM')!r} != expected {expected!r}")
        return None

    def restricted(cmd: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                "ssh",
                "-n",
                "-F",
                "/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                f"UserKnownHostsFile={Path('~/.ssh/known_hosts').expanduser()}",
                "-o",
                "StrictHostKeyChecking=yes",
                "-i",
                str(KEY_PATH),
                "-p",
                str(resolved.port),
                f"{diag_user}@{resolved.hostname}",
                cmd,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    busy(f"{alias}: checking that the new key works and can run nothing else")
    if restricted("@ping").returncode != 0:
        say(f"{BAD} {alias}: enrolled key does not work as {diag_user}")
        return None
    if restricted("rm -rf /tmp/.safereach-escape-probe").returncode == 0:
        say(f"{BAD} {alias}: SECURITY — forced command not enforced. Not enrolling.")
        return None

    say(
        f"{OK} {alias}: user {diag_user}, groups [{info.get('GROUPS', '?')}], "
        f"sudoers {info.get('SUDOERS', '?')}, sshd match {info.get('SSHD_MATCH', '?')}, "
        f"audit {info.get('AUDIT', '?')}, shim {info.get('SHIM')}"
    )
    _grant_log_access(alias, [*ssh_command(), "-o", "BatchMode=yes", alias], conf, diag_user)
    if resolved.user and resolved.user != diag_user:
        _remove_plain_access(alias, [*ssh_command(), "-o", "BatchMode=yes", alias])
    return {
        "alias": alias,
        "hostname": resolved.hostname,
        "user": diag_user,
        "port": resolved.port,
        "description": f"{diag_user}@{resolved.hostname} (hardened)",
        "docker_host": conf["docker_host"],
        "hardened": True,
    }


def _resolve_enroll_names(
    aliases: list[str], args: argparse.Namespace, existing: dict[str, str] | None = None
) -> dict[str, str]:
    """Decide what each host will be called, before any of them are touched.

    Order of authority: an explicit --name, then a --names file, then a prompt, then the
    suggestion. A host already in hosts.yaml suggests the name it has there, so a
    re-enrolment keeps it. Prompting is TTY-gated so scripted and CI enrolment never
    blocks — the regression that would make this feature actively harmful.
    """
    from . import discovery

    existing = existing or {}
    resolved = {a: discovery.resolve_alias(a) for a in aliases}
    suggestions = {
        a: existing.get(a)
        or naming.suggest_alias(a if not naming.is_bare_address(a) else None, r.hostname)
        for a, r in resolved.items()
    }

    if args.name:
        if len(aliases) != 1:
            say(f"{BAD} --name applies to a single host; got {len(aliases)}")
            raise SystemExit(2)
        return {aliases[0]: naming.validate_alias(args.name)}

    if args.names:
        mapping, notes = naming.load_names_file(
            Path(args.names),
            set(aliases) | {r.hostname for r in resolved.values() if r.hostname},
        )
        for note in notes:
            say(f"   note: {note}")
        out = {}
        for a, r in resolved.items():
            out[a] = mapping.get(a) or mapping.get(r.hostname or "") or suggestions[a]
        return out

    if args.no_prompt or not sys.stdin.isatty():
        return suggestions

    say("\nChoose a name for each host (Enter accepts the suggestion):\n")
    out = {}
    for a, r in resolved.items():
        where = f"{r.user}@{r.hostname}" if r.hostname else a
        while True:
            answer = _prompt(f"{where:<32}", suggestions[a])
            try:
                out[a] = naming.validate_alias(answer, existing=set(out.values()))
                break
            except naming.InvalidName as exc:
                say(f"     {exc.render()}")
    say("")
    return out


def _ensure_sudo(alias: str, args: argparse.Namespace, stdin_password: list[str]) -> bool:
    """Make sure the hardened steps can run as root on ``alias``; ask for a password if not.

    Passwordless sudo needs nothing. Otherwise the password comes from
    --sudo-password-stdin (one line, read once for the whole run) or a local `getpass`
    prompt, is checked with `sudo -S true`, and is held only for this run.
    """
    return _ensure_sudo_on(
        alias, [*ssh_command(), "-o", "BatchMode=yes", alias], args, stdin_password
    )


def _ensure_sudo_on(
    alias: str,
    ssh_argv: list[str],
    args: argparse.Namespace,
    stdin_password: list[str],
    *,
    known_needed: bool = False,
) -> bool:
    """`_ensure_sudo` for any admin route; ``known_needed`` skips the passwordless probe."""
    import getpass

    if sudo.has_password(ssh_argv):
        return True
    if not known_needed:
        busy(f"{alias}: checking whether sudo asks for a password there")
        if sudo.passwordless(ssh_argv):
            return True
    if getattr(args, "sudo_password_stdin", False):
        password = stdin_password[0] if stdin_password else ""
    elif not sys.stdin.isatty() or (
        getattr(args, "no_prompt", False) and not getattr(args, "ask_sudo", False)
    ):
        say(
            f"{BAD} {alias}: sudo needs a password there and this run cannot ask "
            "(--no-prompt or no terminal). Run it in a terminal, or pass "
            "--sudo-password-stdin and the password on stdin."
        )
        return False
    else:
        console.settle()
        try:
            password = getpass.getpass(f"[sudo] password for your account on {alias}: ")
        except (EOFError, KeyboardInterrupt):
            say("")
            return False
    if password:
        busy(f"{alias}: checking that password", keep=False)
    if not password or not sudo.verify(ssh_argv, password):
        say(f"{BAD} {alias}: sudo did not accept that password")
        return False
    sudo.set_password(ssh_argv, password)
    return True


def cmd_enroll(args: argparse.Namespace) -> int:
    try:
        return _cmd_enroll(args)
    finally:
        sudo.forget_all()


def _cmd_enroll(args: argparse.Namespace) -> int:
    from . import discovery

    # Read first, before any ssh runs: an ssh client forwards the stdin it inherits.
    stdin_password: list[str] = []
    if getattr(args, "sudo_password_stdin", False):
        stdin_password.append(sys.stdin.readline().rstrip("\r\n"))

    # The file this run writes is merged into, not replaced, so what it already records
    # about a host (log sources, log paths, its name) is read from that same file.
    dest = Path(args.out).expanduser() if args.out else _config_path(args)
    old_text = dest.read_text(encoding="utf-8") if dest.is_file() else None
    try:
        settings: Settings | None = load_settings(
            str(dest) if old_text is not None else args.config
        )
    except (FileNotFoundError, ValueError):
        settings = None

    if args.hosts:
        aliases = args.hosts
    elif args.all:
        names = discovery.candidate_aliases()
        busy(f"Trying the {len(names)} server(s) in ~/.ssh/config", total=len(names))
        found = discovery.discover(aliases=names, probe=True, each=console.tick)
        aliases = [h.alias for h in found if h.usable]
        if not aliases:
            say(f"{WARN} no reachable hosts found in ~/.ssh/config")
            return 1
    else:
        say(f"{BAD} name a host, or pass --all to enroll every reachable host")
        return 2

    if args.allow_exec:
        # Default-deny on both axes. "Any container, any path" is not a policy.
        if not args.hardened:
            say(f"{BAD} --allow-exec requires --hardened")
            return 2
        if not args.exec_container:
            say(f"{BAD} --allow-exec needs at least one --exec-container NAME")
            return 2
        if not args.exec_path or not all(p.startswith("/") for p in args.exec_path):
            say(f"{BAD} --allow-exec needs at least one absolute --exec-path PREFIX")
            return 2

    try:
        log_paths = _enroll_log_paths(aliases, settings, args.log_path)
    except Rejected as rej:
        say(f"{BAD} --log-path: {rej.reason}")
        if rej.suggestion:
            say(f"   {rej.suggestion}")
        return 2
    try:
        cli_sources = dict(logsources.parse_source_arg(s) for s in args.log_source)
    except Rejected as rej:
        say(f"{BAD} --log-source: {rej.reason}")
        return 2

    dest_hosts = hostsfile.entries(old_text)
    replaces = {a: hostsfile.match_key(dest_hosts, a) for a in aliases}
    if not args.replace:
        # Re-enrolling a hardened host in plain mode would quietly move the agent back
        # onto the operator's own account. Refuse before anything on the host changes.
        downgrade = [
            a
            for a, key in replaces.items()
            if key and not args.hardened and _entry_is_hardened(dest_hosts[key])
        ]
        if downgrade:
            for a in downgrade:
                say(
                    f"{BAD} {a}: hosts.yaml has it as hardened ({replaces[a]!r} connects as "
                    f"{dest_hosts[replaces[a]].get('user')!r}); enrolling without --hardened "
                    "would switch the agent to your own account."
                )
            say("   Add --hardened to re-enrol it hardened, or --replace if you mean it.")
            return 2

    # Before the name prompt and before sudo: a host that cannot run the shim is out here,
    # with nothing written to it. --name with several hosts is refused just below, and
    # must be judged on the hosts asked for rather than on the ones left.
    if not args.name or len(aliases) == 1:
        aliases = [
            a
            for a in aliases
            if _host_python_ok(
                a,
                [*ssh_command(), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", a],
                system=args.hardened,
            )
        ]
        if not aliases:
            say(f"\n{BAD} nothing was enrolled")
            return 1

    chosen_names = _resolve_enroll_names(
        aliases, args, existing={a: k for a, k in replaces.items() if k}
    )
    taken = {k for k in dest_hosts if k not in set(replaces.values())}
    clash = [a for a in aliases if chosen_names[a] in taken and not args.replace]
    if args.name and clash:
        # An explicit --name for an entry that points at the same machine is a
        # re-enrolment through another alias (another admin account, say): replace it.
        a, key = clash[0], chosen_names[clash[0]]
        if dest_hosts[key].get("hostname") and (
            dest_hosts[key].get("hostname") == discovery.resolve_alias(a).hostname
        ):
            say(f"   {a}: replacing the existing entry {key!r} (same machine)")
            replaces[a] = key
            clash = []
    if clash:
        for a in clash:
            say(
                f"{BAD} {a}: the name {chosen_names[a]!r} already belongs to another host in {dest}"
            )
        say("   Pick another with --name, or rename the existing entry first.")
        return 2
    config_aliases = set(discovery.candidate_aliases())

    if args.hardened and not all(_ensure_sudo(a, args, stdin_password) for a in aliases):
        return 1

    # Where this host's logs are, decided before anything is installed: the scan uses
    # the same SSH access enrolment does, and the answer goes into the policy written
    # below. A hardened scan runs under sudo so it sees every service's open files.
    log_sources: dict[str, dict[str, dict[str, str]]] = {}
    for alias in aliases:
        ssh_argv = [*ssh_command(), "-o", "BatchMode=yes", alias]
        prior = _existing_host(settings, alias)
        existing = {**(prior.log_sources if prior else {}), **cli_sources}
        # What the host enforces today counts too: hosts.yaml can lag behind it (an
        # earlier run that rewrote the file, or a different copy of it), and a source
        # dropped here is dropped from the host's policy below.
        busy(f"{alias}: reading the policy already on the host, if any")
        on_host = _host_policy_sources(alias, ssh_argv)
        if on_host is not None:
            host_sources, host_paths = on_host
            only = {k: v for k, v in host_sources.items() if k not in existing}
            if only:
                say(
                    f"   {alias}: keeping {len(only)} log source(s) the host has but "
                    f"hosts.yaml does not: {', '.join(sorted(only))}"
                )
                existing = {**only, **existing}
            extra_paths = [p for p in host_paths if p not in log_paths[alias]]
            if extra_paths:
                say(f"   {alias}: keeping log path(s) from the host: {', '.join(extra_paths)}")
                log_paths[alias] = [*log_paths[alias], *extra_paths]
        log_sources[alias] = _choose_log_sources(
            alias, ssh_argv, existing, args, sudo=args.hardened
        )

    if args.hardened:
        say("Hardened enrolment. Uses sudo on the host to create a dedicated account.")
        say(f"Each host gets: unprivileged user {args.diag_user!r} (no sudo, not in the")
        say("docker group), a root-owned shim it cannot rewrite, a read-only docker")
        say("proxy, and a forced-command key.\n")
    else:
        say("Enrolling over your existing SSH access. No sudo, no new system user.")
        say("Each host gets: the shim in ~/.local/bin, and one restricted key entry.")
        say("Your existing authorized_keys entries are not touched.\n")

    try:
        _ensure_local_key()
        shim, expected = _build_shim()
    except RuntimeError as exc:
        say(f"{BAD} {exc}")
        return 1

    if args.hardened:
        enrolled = [
            r
            for alias in aliases
            if (
                r := _enroll_hardened(
                    alias,
                    shim,
                    expected,
                    args.diag_user,
                    args.elevated,
                    args.proxy_port,
                    settings,
                    args.allow_exec,
                    args.exec_container,
                    args.exec_path,
                    log_paths[alias],
                    log_sources[alias],
                )
            )
        ]
    else:
        enrolled = [
            r
            for alias in aliases
            if (
                r := _enroll_one(
                    alias,
                    shim,
                    expected,
                    settings,
                    args.elevated,
                    log_paths[alias],
                    log_sources[alias],
                )
            )
        ]
    if not enrolled:
        say(f"\n{BAD} nothing was enrolled")
        return 1
    args.enrolled = [h["alias"] for h in enrolled]  # for `setup`, which reports the rest

    blocks: list[tuple[str, str | None, list[str]]] = []
    for host in enrolled:
        alias = host["alias"]
        key_name = chosen_names.get(alias) or _yaml_key(host["hostname"] or alias)
        blocks.append(
            (
                key_name,
                replaces.get(alias),
                _host_block(
                    key_name,
                    host,
                    via_ssh_config=alias in config_aliases,
                    elevated=args.elevated,
                    log_paths=log_paths.get(alias) or [],
                    sources=log_sources.get(alias) or {},
                    curl_targets=_existing_curl_targets(settings, alias),
                    allow=_existing_allow(settings, alias),
                ),
            )
        )
    return _write_hosts_file(
        dest,
        old_text,
        blocks,
        replace=args.replace,
        enrolled=enrolled,
        next_steps=getattr(args, "next_steps", True),
    )


#: Header of a hosts.yaml that `enroll` creates. Only written when there is no file yet
#: (or with --replace): an existing file keeps its own header and comments.
ENROLL_HEADER = [
    "# Written by `safereach enroll`.",
    "#",
    "# Each host runs safereach-shim behind an SSH forced command, so the key below can",
    "# invoke nothing else — the allowlist is enforced ON THE HOST, not just here.",
    "#",
    "# Hosts enrolled without --hardened authenticate as your own account, so a shim bug",
    "# would carry your privileges. For a dedicated unprivileged account as well:",
    "#     safereach enroll <alias> --hardened",
    "",
    "defaults:",
    "  audit_log: ~/.local/state/safereach/audit.jsonl",
    "",
    "hosts:",
]


def _host_block(
    key_name: str,
    host: dict[str, Any],
    *,
    via_ssh_config: bool,
    elevated: list[str],
    log_paths: list[str],
    sources: dict[str, dict[str, str]],
    curl_targets: list[str],
    allow: list[str],
) -> list[str]:
    """One host's hosts.yaml block, without line ends."""
    alias = host["alias"]
    # Only delegate to ~/.ssh/config for aliases that are actually Host entries there —
    # that path preserves ProxyJump and friends. Anything else (a bare hostname, or
    # `user@host`) is written explicitly, because asyncssh takes the connect target
    # literally and would try to resolve "user@host" as a DNS name. A hardened host
    # connects as the *diag* account, so it must never resolve through ~/.ssh/config —
    # that would silently reconnect as your own user and bypass the unprivileged account.
    if host.get("hardened") or not via_ssh_config:
        connection = [
            f"    hostname: {host['hostname'] or alias}",
            f"    user: {host['user']}",
            f"    port: {host['port']}",
        ]
        if host.get("hardened") and host.get("docker_host"):
            connection.append(f"    docker_host: {host['docker_host']}")
    else:
        connection = [f"    ssh_config_host: {alias}"]
    return [
        f"  {key_name}:",
        f"    id: {naming.host_id(host['hostname'] or alias, host.get('port') or 22)}",
        *connection,
        f"    key: {KEY_PATH}",
        f'    description: "{host["description"]}"',
        _allow_line(allow),
        curltargets.yaml_line(curl_targets),
        *([f"    elevated: [{', '.join(elevated)}]"] if elevated else []),
        *([f"    log_paths: [{', '.join(log_paths)}]"] if log_paths else []),
        *logsources.yaml_lines(sources),
        "",
    ]


def _entry_is_hardened(entry: dict[str, Any]) -> bool:
    """Whether a hosts.yaml entry connects through a hardened enrolment's diag account.

    The file has no explicit flag, so this reads the marks a hardened enrolment leaves:
    its description, the docker proxy socket, or a direct connection as `diag`.
    """
    if entry.get("ssh_config_host"):
        return False
    return (
        str(entry.get("description") or "").endswith("(hardened)")
        or str(entry.get("docker_host") or "").startswith("unix:///run/safereach/")
        or entry.get("user") == "diag"
    )


def _write_hosts_file(
    dest: Path,
    old_text: str | None,
    blocks: list[tuple[str, str | None, list[str]]],
    *,
    replace: bool,
    enrolled: list[dict[str, Any]],
    next_steps: bool = True,
) -> int:
    """Merge (or, with --replace, rewrite) hosts.yaml; back it up first; say what changed."""
    if old_text is None or replace:
        body = [*ENROLL_HEADER]
        for _key, _replaces, lines in blocks:
            body += lines
        text = "\n".join(body)
        kept: list[str] = []
        dropped = (
            [k for k in hostsfile.entries(old_text) if k not in {b[0] for b in blocks}]
            if old_text
            else []
        )
        summary = f"{len(blocks)} enrolled ({', '.join(b[0] for b in blocks)})"
        if dropped:
            summary += f", {len(dropped)} removed by --replace ({', '.join(dropped)})"
    else:
        result = hostsfile.merge(old_text, blocks)
        text, kept = result.text, result.kept
        summary = f"{len(blocks)} enrolled ({', '.join(b[0] for b in blocks)})"
        if kept:
            summary += f", {len(kept)} kept ({', '.join(kept)})"
    saved = hostsfile.backup(dest)
    hostsfile.atomic_write(dest, text)
    say(f"\n{OK} enrolled {len(enrolled)} host(s); wrote {dest}: {summary}")
    if saved:
        say(f"   previous version saved as {saved.name}")
    if next_steps:
        say("")
        _next_steps_after_enroll()
    return 0


def _next_steps_after_enroll() -> None:
    """Suggest `install` only when an agent needs it; otherwise say what does."""
    missing = _agents_needing_install()
    if missing:
        say(f"Next:  safereach install    ({', '.join(missing)} not on {__version__})")
        say("       then restart your agents.")
    else:
        say("Next:  restart your agents to pick up the new hosts.")


# --------------------------------------------------------------------------------------
# rename
# --------------------------------------------------------------------------------------


def _prompt(label: str, default: str) -> str:
    """Ask on stderr, read from stdin. Non-interactive runs take the default silently.

    stdout is the JSON-RPC channel in server mode, and a prompt that blocks a scripted
    run is worse than one that never appears — so this only engages on a TTY.
    """
    if not sys.stdin.isatty():
        return default
    console.settle()
    sys.stderr.write(f"  {label} [{default}] > ")
    sys.stderr.flush()
    try:
        answer = input().strip()
    except (EOFError, KeyboardInterrupt):
        sys.stderr.write("\n")
        return default
    return answer or default


def _rewrite_alias(text: str, old: str, new: str) -> str:
    """Swap one top-level host key, leaving the rest of the file untouched.

    Targeted text editing rather than a YAML round-trip, for the same reason the Codex
    TOML adapter does it: a round-trip discards the comments the file is full of.
    """
    pattern = re.compile(rf"^(\s{{2}}){re.escape(old)}(\s*:\s*)$", re.MULTILINE)
    replaced, count = pattern.subn(rf"\g<1>{new}\g<2>", text)
    if count != 1:
        raise RuntimeError(f"expected exactly one host entry named {old!r}, found {count}")
    return replaced


def _apply_renames(settings: Settings, pairs: list[tuple[str, str]]) -> int:
    """Rename hosts in place. Purely local — the remote never knew the name."""
    path = settings.source_path
    if path is None:
        say(f"{BAD} no config file to rewrite")
        return 1

    text = path.read_text(encoding="utf-8")
    taken = set(settings.hosts)
    audit = AuditLog(settings.audit_path())
    done = 0

    for old, new in pairs:
        if old == new:
            continue
        if old not in settings.hosts:
            say(f"{WARN} {old}: no such host, skipping")
            continue
        try:
            checked = naming.validate_alias(new, existing=taken - {old})
        except naming.InvalidName as exc:
            say(f"{BAD} {old} -> {new}: {exc.render()}")
            continue

        cfg = settings.hosts[old]
        try:
            text = _rewrite_alias(text, old, checked)
        except RuntimeError as exc:
            say(f"{BAD} {old}: {exc}")
            continue

        # The auto-generated description repeats the address; once renamed it is noise.
        stale = f'description: "{cfg.description}"'
        if cfg.description.endswith("(hardened)") or "@" in cfg.description:
            text = text.replace(stale, f'description: "{cfg.description}"')

        taken.discard(old)
        taken.add(checked)
        audit.renamed(old=old, new=checked, host_id=cfg.id)
        say(f"{OK} {old} -> {checked}")
        done += 1

    if not done:
        say("nothing renamed")
        return 1

    backup = path.with_suffix(path.suffix + f".bak-{time.strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(path, backup)
    path.write_text(text, encoding="utf-8")
    say(f"\n{OK} rewrote {path} ({done} renamed; backup {backup.name})")
    say("   No re-enrolment needed — the remote host never knew the name.")
    return 0


def cmd_rename(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    if not settings.hosts:
        say(f"{BAD} no hosts configured")
        return 1

    if args.write_names:
        naming.write_names_file(settings.hosts, Path(args.write_names).expanduser())
        say(f"{OK} wrote {args.write_names} — edit the names, then: rename --from that file")
        return 0

    pairs: list[tuple[str, str]] = []

    if args.from_file:
        known = (
            set(settings.hosts)
            | {h.hostname or "" for h in settings.hosts.values()}
            | {h.ssh_config_host or "" for h in settings.hosts.values()}
        )
        mapping, notes = naming.load_names_file(Path(args.from_file), known - {""})
        for note in notes:
            say(f"   note: {note}")
        by_identifier = {}
        for alias, cfg in settings.hosts.items():
            for ident in (alias, cfg.hostname, cfg.ssh_config_host):
                if ident:
                    by_identifier[ident] = alias
        for identifier, new in mapping.items():
            current = by_identifier.get(identifier)
            if current is None:
                say(f"{WARN} {identifier}: no configured host matches, skipping")
                continue
            pairs.append((current, new))

    elif args.interactive or (not args.old and sys.stdin.isatty()):
        say("Rename hosts (Enter keeps the current name):\n")
        for alias, cfg in settings.hosts.items():
            hint = naming.suggest_alias(cfg.ssh_config_host, cfg.hostname)
            suggestion = alias if not naming.is_bare_address(alias) else hint
            pairs.append((alias, _prompt(f"{cfg.hostname or alias:<24}", suggestion)))

    elif args.old and args.new:
        pairs.append((args.old, args.new))
    else:
        say(f"{BAD} give OLD NEW, or --from FILE, or --interactive")
        return 2

    return _apply_renames(settings, pairs)


# --------------------------------------------------------------------------------------
# validate (offline allowlist check)
# --------------------------------------------------------------------------------------


def cmd_validate(args: argparse.Namespace) -> int:
    """Check a command against the allowlist without connecting to anything.

    Useful when extending commands.yaml: it shows the exact string that would go over the
    wire, including force-injected flags.
    """
    spec = load_command_spec()
    ctx: dict[str, Any] = {"curl_targets": args.curl_targets or []}
    allow = None

    if args.host:
        settings = load_settings(args.config)
        host = settings.host(args.host)
        allow = host.allow or None
        ctx["curl_targets"] = list(host.curl_targets)
        ctx["log_path_prefixes"] = host.log_dirs()

    try:
        result = validate(args.command, spec, allow=allow, ctx=ctx)
    except Rejected as rej:
        say(rej.render())
        return 1
    say(f"{OK} accepted")
    say(f"   would execute: {render(result.argv)}")
    if result.injected:
        say(f"   force-injected: {' '.join(result.injected)}")
    return 0


# --------------------------------------------------------------------------------------
# doctor
# --------------------------------------------------------------------------------------


def _fix_stale(
    rows: list[tuple[str, str, str]],
    settings: Settings,
    args: argparse.Namespace,
    expected: str,
) -> list[tuple[str, str, str]]:
    """`doctor --fix`: re-push the shim to every host whose shim is stale.

    Runs after the probe rather than inside it, because the update verifies itself with
    a fresh probe of its own.
    """
    stale = [alias for marker, alias, detail in rows if marker == BAD and " != expected " in detail]
    if getattr(args, "force", False):
        stale += [a for marker, a, detail in rows if marker == BAD and "newer shim" in detail]
    if not stale:
        return rows
    try:
        shim_path, built = _build_shim()
    except RuntimeError as exc:
        return [(m, a, f"{d} (could not build the shim: {exc})") for m, a, d in rows]
    fixed: dict[str, tuple[str, str, str]] = {}
    for alias in stale:
        ok, detail = _update_shim(settings.hosts[alias], settings, args, shim_path, built)
        fixed[alias] = (OK if ok else BAD, alias, f"shim was stale; {detail}")
    return [fixed.get(alias, (m, alias, d)) for m, alias, d in rows]


async def _unknown_source(pool: SSHPool, host: HostConfig) -> str | None:
    """The first hosts.yaml log source the host's own policy does not have, if one is found.

    One read through the enrolled key. The agent is shown hosts.yaml's list, so a host
    answering "not a log source" for it fails every read_logs while doctor said "ok".
    """
    if not host.log_sources:
        return None
    name = sorted(host.log_sources)[0]
    wire = "@logs " + json.dumps({"source": name, "lines": 1})
    try:
        res = await pool.run(host, wire, log_output=True)
    except SSHError:
        return None
    return name if NOT_A_SOURCE in (res.stderr + res.stdout) else None


async def _probe_hosts(settings: Settings, expected: str) -> list[tuple[str, str, str]]:
    pool = SSHPool(settings.defaults)
    rows: list[tuple[str, str, str]] = []
    try:

        async def one(host: HostConfig) -> tuple[str, str, str]:
            try:
                version, code = await pool.shim_probe(host)
            except SSHError as exc:
                return (BAD, host.alias, str(exc))
            finally:
                console.tick()
            if version is None:
                if code == SHELL_ANSWERED and host.shim_required(settings.defaults):
                    return (BAD, host.alias, unrestricted_key_message(host.alias))
                if code == SHELL_ANSWERED:
                    return (WARN, host.alias, "client-only: no shim, this key has a shell")
                return (
                    WARN,
                    host.alias,
                    f"reachable, no shim — run `safereach enroll {host.alias}`",
                )
            if version != expected:
                if fingerprints.classify(version, expected) == "unknown":
                    # The host is AHEAD: a newer safereach updated it. Pushing this
                    # version's shim would be a downgrade, so the advice is the opposite.
                    return (
                        BAD,
                        host.alias,
                        f"host runs a newer shim {version} than this safereach "
                        f"{__version__} ({expected}) — update this machine: "
                        "`uvx safereach@latest install`, then restart your agents",
                    )
                # Drift is the realistic failure mode — every release that changes the
                # spec causes it. `doctor --fix` re-pushes (see cmd_doctor) rather than
                # telling you to run yet another command.
                return (
                    BAD,
                    host.alias,
                    f"shim {fingerprints.describe(version)} != expected {expected} — run "
                    f"`safereach doctor --fix` or `safereach shim-update {host.alias}`",
                )
            unknown = await _unknown_source(pool, host)
            if unknown:
                return (
                    BAD,
                    host.alias,
                    f"shim {version}, but the host does not know log source {unknown!r} that "
                    "hosts.yaml lists — it is reading a different policy (often a leftover "
                    "/etc/safereach/config.json, read before the plain-mode one). See "
                    f"`safereach logs {host.alias} --check`",
                )
            return (OK, host.alias, f"reachable, shim {version}")

        rows = list(await asyncio.gather(*(one(h) for h in settings.hosts.values())))
    finally:
        await pool.close()
    return rows


# --------------------------------------------------------------------------------------
# unenroll
# --------------------------------------------------------------------------------------

#: Runs as the account we connect with, no sudo. Reverses plain `enroll`: our key line
#: out of this account's authorized_keys, the user-local shim and policy gone. Every step
#: is idempotent, so running this on a host that was only ever hardened is harmless.
UNENROLL_USER_SCRIPT = r"""set -eu
if [ -f "$HOME/.ssh/authorized_keys" ]; then
    cp "$HOME/.ssh/authorized_keys" "$HOME/.ssh/.ak.new"
{strip}
    mv "$HOME/.ssh/.ak.new" "$HOME/.ssh/authorized_keys"
    chmod 600 "$HOME/.ssh/authorized_keys"
fi
rm -f "$HOME/.local/bin/safereach-shim"
rm -rf "$HOME/.config/safereach-shim"
[ "{purge_log}" = "1" ] && rm -f "$HOME/.safereach-shim.jsonl"
echo "USER_CLEANUP=done"
"""

#: Runs as root. Reverses `enroll --hardened` and `provision`, in the order that keeps
#: every intermediate state safe: the daemon-level restrictions go first only after the
#: replacement config validates, the iptables rule goes before the account it names is
#: deleted, and the audit log has its append-only flag cleared before anything touches
#: it. The log itself is KEPT unless asked otherwise: it is the record of what the agent
#: did on this host, and removal is exactly when someone may want to read it.
UNENROLL_ROOT_SCRIPT = r"""set -eu
DIAG_USER="{diag_user}"
REMOVE_USER="{remove_user}"
PURGE_LOG="{purge_log}"
PROXY_PORT="{proxy_port}"

# --- sshd drop-in: remove, validate, reload; never leave sshd unable to restart ----
SSHD="absent"
if [ -f /etc/ssh/sshd_config.d/zz-safereach-diag.conf ]; then
    rm -f /etc/ssh/sshd_config.d/zz-safereach-diag.conf
    if sshd -t 2>/dev/null; then
        (systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null) \
            && SSHD="removed" || SSHD="removed-not-reloaded"
    else
        SSHD="removed-config-invalid"
    fi
fi
echo "SSHD=$SSHD"

# --- sudoers ------------------------------------------------------------------------
rm -f /etc/sudoers.d/safereach
echo "SUDOERS=removed"

# --- docker proxy, its socket, its tmpfiles entry, and the TCP-fallback firewall rule -
if command -v docker >/dev/null 2>&1; then
    docker rm -f safereach-docker-proxy >/dev/null 2>&1 && echo "PROXY=removed" || echo "PROXY=absent"
else
    echo "PROXY=no-docker"
fi
if command -v iptables >/dev/null 2>&1 && id -u "$DIAG_USER" >/dev/null 2>&1; then
    while iptables -D OUTPUT -o lo -p tcp --dport "$PROXY_PORT" -m owner ! --uid-owner "$DIAG_USER" -j REJECT 2>/dev/null; do :; done
fi
rm -f /etc/tmpfiles.d/safereach.conf
rm -rf /run/safereach

# --- shim and policy ------------------------------------------------------------------
rm -f /usr/local/bin/safereach-shim
rm -rf /etc/safereach
echo "SHIM=removed"

# --- the key line in the diag account's authorized_keys --------------------------------
if id -u "$DIAG_USER" >/dev/null 2>&1; then
    HOME_DIR=$(getent passwd "$DIAG_USER" | cut -d: -f6)
    if [ -f "$HOME_DIR/.ssh/authorized_keys" ]; then
        cp "$HOME_DIR/.ssh/authorized_keys" "$HOME_DIR/.ssh/.ak.new"
{strip}
        mv "$HOME_DIR/.ssh/.ak.new" "$HOME_DIR/.ssh/authorized_keys"
        chown "$DIAG_USER" "$HOME_DIR/.ssh/authorized_keys"; chmod 600 "$HOME_DIR/.ssh/authorized_keys"
    fi
    echo "KEY=removed"
else
    echo "KEY=no-such-user"
fi

# --- audit log: keep by default; it is the evidence --------------------------------
if [ -f /var/log/safereach.jsonl ]; then
    chattr -a /var/log/safereach.jsonl 2>/dev/null || true
    if [ "$PURGE_LOG" = "1" ]; then rm -f /var/log/safereach.jsonl; echo "LOG=purged"; else echo "LOG=kept"; fi
else
    echo "LOG=absent"
fi

# --- the account, only when asked ---------------------------------------------------
if [ "$REMOVE_USER" = "1" ] && id -u "$DIAG_USER" >/dev/null 2>&1; then
    pkill -u "$DIAG_USER" 2>/dev/null || true
    userdel -r "$DIAG_USER" 2>/dev/null || userdel "$DIAG_USER"
    echo "USER=removed"
else
    echo "USER=kept"
fi
"""


def _remove_host_entry(text: str, alias: str) -> str:
    """Delete one top-level host block from hosts.yaml, leaving everything else as is.

    Targeted text editing for the same reason `_rewrite_alias` is: a YAML round-trip
    would discard the comments the file is full of. A block runs from the host's own
    key line to the next line that is not indented deeper than it (the next host, or a
    top-level key, or the end of the file).
    """
    lines = text.splitlines(keepends=True)
    head = re.compile(rf"^  {re.escape(alias)}\s*:\s*$")
    starts = [i for i, line in enumerate(lines) if head.match(line.rstrip("\n"))]
    if len(starts) != 1:
        raise RuntimeError(f"expected exactly one host entry named {alias!r}, found {len(starts)}")
    start = starts[0]
    end = start + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() and not line.startswith("   ") and not line.startswith("\t"):
            break
        end += 1
    # Trailing blank lines inside the block belong to it, not to the next host.
    return "".join(lines[:start] + lines[end:])


def _admin_ssh_argv(host: HostConfig, alias: str, args: argparse.Namespace) -> list[str]:
    """How to reach the host with the operator's OWN access, for the cleanup itself.

    The enrolled key cannot do this — it can only invoke the shim, which is the point —
    so the route is the same one enrolment used: an ssh_config alias when one resolves
    to this host, else admin@hostname.
    """
    from . import discovery

    if args.via:
        return [*ssh_command(), "-o", "BatchMode=yes", args.via]
    if host.uses_ssh_config and host.ssh_config_host:
        return [*ssh_command(), "-o", "BatchMode=yes", host.ssh_config_host]
    resolved = discovery.resolve_alias(alias)
    if resolved.status != "error" and resolved.hostname and resolved.hostname == host.hostname:
        return [*ssh_command(), "-o", "BatchMode=yes", alias]
    port = str(host.ssh_port(Settings().defaults))
    return [*ssh_command(), "-o", "BatchMode=yes", "-p", port, f"{args.admin_user}@{host.hostname}"]


def _enrolled_key_still_works(host: HostConfig, settings: Settings) -> bool:
    """The check that decides whether the host may leave hosts.yaml."""
    from . import discovery

    key = host.expanded_key() or KEY_PATH
    if host.uses_ssh_config and host.ssh_config_host:
        resolved = discovery.resolve_alias(host.ssh_config_host)
        target, port, user = resolved.hostname, resolved.port, resolved.user
    else:
        target, port, user = host.hostname, host.ssh_port(settings.defaults), host.user
    if not target or not user:
        return False
    proc = subprocess.run(
        [
            "ssh",
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            f"UserKnownHostsFile={host.expanded_known_hosts(settings.defaults)}",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=15",
            "-i",
            str(key),
            "-p",
            str(port),
            f"{user}@{target}",
            "@ping",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    return proc.returncode == 0


def cmd_unenroll(args: argparse.Namespace) -> int:
    """Take a host out: every root-owned piece on the host, the key line, then the config.

    The order is deliberate. The host is cleaned first and the enrolled key is then
    PROVED dead against it; only after that does the entry leave hosts.yaml. A host that
    still answers the key stays in the file, marked, so nothing is forgotten while it can
    still be reached.
    """
    try:
        settings = load_settings(args.config)
        host = settings.host(args.host)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        say(f"{BAD} {exc}")
        return 1
    alias = host.alias

    proxy_port = "2375"
    if host.docker_host and host.docker_host.startswith("tcp://"):
        proxy_port = host.docker_host.rsplit(":", 1)[-1].rstrip("/") or "2375"
    strip_user = _strip_markers_sh('"$HOME/.ssh/.ak.new"')
    strip_root = _strip_markers_sh('"$HOME_DIR/.ssh/.ak.new"')
    user_script = UNENROLL_USER_SCRIPT.format(strip=strip_user, purge_log=int(args.purge_log))
    root_script = UNENROLL_ROOT_SCRIPT.format(
        diag_user=host.user or "diag",
        remove_user=int(args.remove_user),
        purge_log=int(args.purge_log),
        proxy_port=proxy_port,
        strip=strip_root,
    )

    say(f"About to unenrol {alias} ({host.hostname or host.ssh_config_host}):")
    say("  - remove our key line from the account's authorized_keys")
    say("  - remove the user-local shim and policy (plain enrol)")
    say("  - as root, if sudo works: sshd drop-in, sudoers, docker proxy, /etc/safereach,")
    say("    /usr/local/bin/safereach-shim, the diag account's key line (hardened enrol)")
    say(
        f"  - {'DELETE' if args.remove_user else 'keep'} the diag account "
        f"({'--remove-user' if args.remove_user else 'pass --remove-user to delete it'})"
    )
    say(
        f"  - {'purge' if args.purge_log else 'keep'} the host audit log "
        f"({'--purge-log' if args.purge_log else 'pass --purge-log to delete it'})"
    )
    say("  - prove the enrolled key no longer works, then drop the entry from hosts.yaml")
    say("")
    if args.plain_only:
        plain = PLAIN_CLEANUP_SCRIPT.format(strip=strip_user)
        say(f"Removing only plain-mode access from {alias}: our key line in your account's")
        say("authorized_keys, ~/.local/bin/safereach-shim and ~/.config/safereach-shim/.")
        say("The hardened setup (diag account, /etc/safereach, proxy) and hosts.yaml stay.")
        if args.dry_run:
            say(plain)
            return 0
        if not args.yes:
            say("This modifies a remote host. Re-run with --yes to proceed (or --dry-run).")
            return 1
        return 0 if _remove_plain_access(alias, _admin_ssh_argv(host, alias, args)) else 1
    if args.dry_run:
        say("--- as the connecting account ---")
        say(user_script)
        say("--- as root ---")
        say(root_script)
        return 0
    if not args.yes:
        say("This modifies a remote host. Re-run with --yes to proceed (or --dry-run to inspect).")
        return 1

    if not args.local_only:
        ssh_argv = _admin_ssh_argv(host, alias, args)
        busy(f"{alias}: removing the key line and the account's own shim")
        run = subprocess.run(
            [*ssh_argv, "bash -s"], input=user_script, capture_output=True, text=True, check=False
        )
        if run.returncode != 0:
            say(
                f"{BAD} {alias}: could not reach the host as an administrator: "
                f"{(run.stderr or run.stdout).strip()[-200:]}"
            )
            say("   If the host is gone for good, re-run with --local-only to drop the entry.")
            return 1
        say(f"{OK} {alias}: user-level cleanup done")

        busy(f"{alias}: checking for passwordless sudo")
        sudo_ok = (
            subprocess.run(
                [*ssh_argv, "sudo -n true"], capture_output=True, text=True, check=False
            ).returncode
            == 0
        )
        if sudo_ok:
            busy(f"{alias}: removing what hardened enrolment installed")
            # Read grants on application log directories go first, while the policy that
            # records them still exists. A plain host has no root policy; nothing to do.
            _, res, _ = logsources.run_hostlogs(
                ssh_argv, "apply", {"log_sources": {}, "log_path_prefixes": []}, sudo=True
            )
            if res and res.get("revoked"):
                say(f"{OK} {alias}: removed read access on {', '.join(res['revoked'])}")
            run = subprocess.run(
                [*ssh_argv, "sudo -n bash -s"],
                input=root_script,
                capture_output=True,
                text=True,
                check=False,
            )
            info = dict(line.split("=", 1) for line in run.stdout.splitlines() if "=" in line)
            if run.returncode != 0:
                say(
                    f"{BAD} {alias}: root cleanup failed: {(run.stderr or run.stdout).strip()[-300:]}"
                )
                return 1
            say(
                f"{OK} {alias}: root cleanup — sshd {info.get('SSHD')}, proxy {info.get('PROXY')}, "
                f"shim {info.get('SHIM')}, key {info.get('KEY')}, log {info.get('LOG')}, "
                f"account {info.get('USER')}"
            )
            if info.get("SSHD") == "removed-config-invalid":
                say(
                    f"{WARN} {alias}: sshd config did not validate after removing the drop-in; "
                    "sshd was NOT reloaded. Check `sshd -t` on the host before its next restart."
                )
        else:
            say(
                f"{WARN} {alias}: no passwordless sudo via this route, so any hardened state "
                "(diag account, /etc/safereach, proxy, sudoers, sshd drop-in) is still there. "
                "Re-run with --via <admin alias> or --admin-user."
            )

        busy(f"{alias}: proving the enrolled key no longer works")
        if _enrolled_key_still_works(host, settings):
            say(
                f"{BAD} {alias}: the enrolled key STILL authenticates. The host stays in "
                "hosts.yaml until that is fixed — check the account's authorized_keys by hand."
            )
            return 1
        say(f"{OK} {alias}: enrolled key refused — the host no longer answers to it")
    else:
        say(
            f"{WARN} {alias}: --local-only — nothing on the host was touched; if it still "
            "exists, the enrolled key remains authorised there"
        )

    path = settings.source_path
    if path is None:
        say(f"{BAD} no config file to rewrite")
        return 1
    try:
        text = _remove_host_entry(path.read_text(encoding="utf-8"), alias)
    except RuntimeError as exc:
        say(f"{BAD} {exc}")
        return 1
    backup = path.with_suffix(path.suffix + f".bak-{time.strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(path, backup)
    path.write_text(text, encoding="utf-8")
    AuditLog(settings.audit_path()).write(decision="unenrolled", host=alias, host_id=host.id)
    say(f"{OK} removed {alias} from {path} (backup {backup.name})")
    if len(settings.hosts) == 1:
        say(
            "   That was the last host. The local key under "
            f"{KEY_DIR} is kept; delete it yourself if nothing else uses it."
        )
    return 0


def _host_mode(host: HostConfig, settings: Settings) -> tuple[str, str]:
    """What the config alone can say about a host's security mode, and how to style it.

    `hardened` cannot be told from the file — the account on the far end decides that,
    which is `doctor`'s job. What the file does know is whether the host has a remote
    validator at all, and whether it connects through the operator's own ssh config.
    """
    if not host.shim_required(settings.defaults):
        return "client-only", "bad"
    if host.uses_ssh_config:
        return "ssh-config", "warn"
    return "enrolled", "ok"


def cmd_hosts(args: argparse.Namespace) -> int:
    """List every configured host with its address — the operator's view, not the agent's.

    `list_hosts` on the MCP side hides hostnames on purpose, so the agent never learns an
    address. That reasoning does not apply to the person at the terminal who wrote the
    file. Reads the config only; no network, so it is instant and works offline.
    """
    try:
        settings = load_settings(args.config)
    except (FileNotFoundError, ValueError) as exc:
        say(f"{BAD} {exc}")
        return 1

    rows = []
    for alias, host in settings.hosts.items():
        mode, style = _host_mode(host, settings)
        rows.append(
            {
                "alias": alias,
                "address": host.hostname or f"~/.ssh/config: {host.ssh_config_host}",
                "user": host.user or "",
                "port": host.ssh_port(settings.defaults),
                "mode": mode,
                "description": host.description or "",
                "_style": style,
            }
        )

    if args.json:
        # stdout on purpose: this is a subcommand, not the server, and the point of
        # --json is to be piped into something.
        print(
            json.dumps(
                [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows], indent=2
            )
        )
        return 0

    if not rows:
        say(f"{WARN} no hosts configured in {settings.source_path}")
        say("   enrol one with: safereach enroll <host>")
        return 1

    table = status_table(
        "Alias",
        "Address",
        "User",
        "Port",
        "Mode",
        "Description",
        title=f"Hosts ({len(rows)}) — {settings.source_path}",
    )
    for r in rows:
        table.add_row(
            f"[host]{r['alias']}[/host]",
            r["address"],
            r["user"],
            str(r["port"]),
            f"[{r['_style']}]{r['mode']}[/{r['_style']}]",
            f"[muted]{r['description']}[/muted]",
        )
    console.print(table)
    if any(r["mode"] != "enrolled" for r in rows):
        say("")
        say("   client-only: no remote validator; ssh-config: connects as your own account.")
        say("   Run `safereach doctor` to see which enrolled hosts are hardened.")
    return 0


def _agent_rows() -> list[tuple[str, str, str]]:
    """``(marker, agent, detail)`` for every detected agent's safereach registration.

    "registered" alone hid the real problem in 0.5.2: Claude Desktop was registered, but
    pinned to 0.5.0. A pin to another version is a problem; no pin is a warning.
    """
    rows = []
    for adapter in ad.detect_all():
        reg = ad.read_registration(adapter)
        if reg.state == "unknown":
            continue  # registered through a CLI whose config this tool does not read
        if reg.state == "unreadable":
            rows.append((WARN, adapter.label, f"could not read {reg.path}"))
        elif reg.state == "absent":
            rows.append(("  ", adapter.label, "not registered"))
        elif reg.version == __version__:
            rows.append((OK, adapter.label, f"registered ({reg.version})"))
        elif reg.version:
            rows.append(
                (
                    BAD,
                    adapter.label,
                    f"registered ({reg.version} — this is {__version__}; run `safereach install`)",
                )
            )
        else:
            rows.append(
                (WARN, adapter.label, f"registered, unpinned ({reg.command}); version unknown")
            )
    return rows


def _agents_needing_install() -> list[str]:
    """Agents that are detected but not registered, or registered to another version."""
    return [label for marker, label, detail in _agent_rows() if marker in (BAD, "  ")]


def _report_processes() -> int:
    """`doctor --processes`: running safereach servers, and which are older than this."""
    procs = ad.server_processes()
    if not procs:
        say("   no running safereach servers found")
        return 0
    stale = 0
    for pid, version, _command in procs:
        if version not in ("?", __version__):
            stale += 1
            say(f"{BAD} server pid {pid}: safereach {version} — restart that agent")
        else:
            say(f"{OK if version == __version__ else '  '} server pid {pid}: safereach {version}")
    return stale


def cmd_doctor(args: argparse.Namespace) -> int:
    _read_stdin_password(args)
    try:
        return _cmd_doctor(args)
    finally:
        sudo.forget_all()


def _cmd_doctor(args: argparse.Namespace) -> int:
    problems = 0

    try:
        settings = load_settings(args.config)
    except (FileNotFoundError, ValueError) as exc:
        say(f"{BAD} config: {exc}")
        return 1
    say(f"{OK} config: {settings.source_path} ({len(settings.hosts)} host(s))")

    # Mode. The file holds hostnames, usernames and key paths.
    if settings.source_path:
        mode = stat.S_IMODE(settings.source_path.stat().st_mode)
        if mode & 0o077:
            say(
                f"{WARN} config is mode {mode:04o}; tighten with `chmod 600 {settings.source_path}`"
            )
            problems += 1

    try:
        spec = load_command_spec()
        expected = fingerprint(spec)
        say(f"{OK} command spec: {len(spec)} binaries, fingerprint {expected}")
    except Exception as exc:  # noqa: BLE001
        say(f"{BAD} command spec: {exc}")
        return 1

    # Keys and known_hosts, checked locally before any network work.
    for alias, host in settings.hosts.items():
        key = host.expanded_key()
        # No `key:` means ssh-agent or the default identities: no file to check.
        if key is not None:
            if not key.is_file():
                say(f"{BAD} {alias}: key {key} not found")
                problems += 1
                continue
            mode = stat.S_IMODE(key.stat().st_mode)
            if mode & 0o077:
                say(f"{WARN} {alias}: key {key} is mode {mode:04o}; ssh may refuse it")
                problems += 1
        kh = host.expanded_known_hosts(settings.defaults)
        if not kh.is_file():
            say(f"{BAD} {alias}: known_hosts {kh} not found — host keys cannot be verified")
            problems += 1

    # Agent registrations, and which version each one will actually launch.
    for marker, label, detail in _agent_rows():
        say(f"{marker} {label}: {detail}")
        if marker == BAD:
            problems += 1
    if args.processes:
        problems += _report_processes()

    if args.offline:
        say("\n(skipping connectivity checks: --offline)")
        return 1 if problems else 0

    if not settings.hosts:
        return 1 if problems else 0

    console.print()
    table = status_table("", "Host", "Status", title="Connectivity")
    count = len(settings.hosts)
    busy(f"Connecting to {count} host(s)", total=count, keep=False)
    rows = asyncio.run(_probe_hosts(settings, expected))
    if args.fix:
        rows = _fix_stale(rows, settings, args, expected)
    for marker, alias, detail in rows:
        status = {OK: "ok", WARN: "warn"}.get(marker, "bad")
        table.add_row(status_mark(status), f"[host]{alias}[/host]", runnable(detail))
        if marker != OK:
            problems += 1
    console.print(table)

    # Advice, not a problem: the host works, but the agent will be guessing at paths.
    for host in settings.hosts.values():
        if not host.log_sources:
            say(
                f"{WARN} {host.alias}: no log sources — the agent can read only /var/log and "
                f"journald. Run `safereach logs scan {host.alias}`, then "
                f"`safereach logs {host.alias} --check`."
            )

    say("")
    say(f"{OK} no problems found" if not problems else f"{WARN} {problems} problem(s) above")
    return 1 if problems else 0


# --------------------------------------------------------------------------------------
# logs — the host's named log sources, after enrolment
# --------------------------------------------------------------------------------------


def _set_host_log_sources(text: str, key: str, sources: dict[str, dict[str, str]]) -> str:
    """Replace one host's ``log_sources:`` block in hosts.yaml, leaving the rest as is.

    Text-level, like `_remove_host_entry`, so the file's comments survive.
    """
    lines = text.splitlines(keepends=True)
    head = re.compile(rf"^  {re.escape(key)}\s*:\s*$")
    starts = [i for i, line in enumerate(lines) if head.match(line.rstrip("\n"))]
    if len(starts) != 1:
        raise RuntimeError(f"expected exactly one host entry named {key!r}, found {len(starts)}")
    start = starts[0]
    end = start + 1
    while end < len(lines) and (
        not lines[end].strip() or lines[end].startswith("   ") or lines[end].startswith("\t")
    ):
        end += 1
    kept: list[str] = []
    skipping = False
    for line in lines[start + 1 : end]:
        if line.startswith("    log_sources:"):
            skipping = True
            continue
        if skipping and line.startswith("      "):
            continue
        skipping = False
        kept.append(line)
    while kept and not kept[-1].strip():
        kept.pop()
    new_block = kept + [line + "\n" for line in logsources.yaml_lines(sources)] + ["\n"]
    return "".join(lines[: start + 1] + new_block + lines[end:])


def _scan_sources(
    host: HostConfig, ssh_argv: list[str], args: argparse.Namespace
) -> dict[str, dict[str, str]] | None:
    params = logsources.discovery_params(root_if_hardened=True)
    busy(f"{host.alias}: looking for log files, services and containers")
    code, facts, err = logsources.run_hostlogs(ssh_argv, "discover", params, sudo=False)
    if code == 3:
        code, facts, err = logsources.run_hostlogs(ssh_argv, "discover", params, sudo=True)
    if code != 0 or not facts or "dirs" not in facts:
        say(f"{BAD} {host.alias}: log scan failed: {(err or f'exit {code}')[-200:]}")
        return None
    candidates, skipped = logsources.build_candidates(facts, host.log_sources)
    hint = logsources.access_hint(host.alias, facts)
    if hint:
        say(f"{WARN} {hint}")
    if args.accept_detected:
        for c in candidates:
            c.selected = True
    elif sys.stdin.isatty() and not args.no_prompt:
        return logsources.choose(host.alias, candidates, skipped, ask=_ask, show=say)
    say(logsources.render_checklist(host.alias, candidates, skipped))
    return {c.name: c.spec for c in candidates if c.selected}


#: What the shim says when a source named in hosts.yaml is not in the host's own policy.
NOT_A_SOURCE = "is not a log source on this host"


def _source_row(name: str, code: int, stdout: str, stderr: str) -> tuple[str, str, str]:
    """One `logs --check` row from the shim's answer to ``@logs``."""
    first = (stderr.strip().splitlines() or [""])[0]
    out = stdout.strip()
    if code not in (0, 1):
        return BAD, name, first[-160:] or f"exit {code}"
    # `docker logs` for a container that is gone prints the daemon's error and exits 1;
    # 0.5.2 printed that as "ok".
    for line in (out + "\n" + stderr).splitlines():
        if line.startswith("Error response from daemon:") or line.startswith("Error: No such"):
            return BAD, name, line.strip()[:160]
    if not out:
        return WARN, name, "readable, but empty"
    return OK, name, out.splitlines()[-1][:100]


def policy_drift_hint(alias: str, rejected: int, total: int) -> str:
    """Why sources hosts.yaml lists are unknown to the host, and what to run."""
    head = (
        f"{WARN} {alias}: {rejected} of {total} log source(s) in hosts.yaml are unknown to the host"
    )
    if rejected < total:
        return (
            f"{head}: they were added to hosts.yaml without updating the host. "
            f"Re-add them with `safereach logs add {alias} NAME=SPEC`, or re-enrol."
        )
    return (
        f"{head}: it is reading a different policy from the one enrolment wrote — usually a "
        "leftover /etc/safereach/config.json, which the shim reads before the plain-mode "
        f"~/.config/safereach-shim/config.json. Enrol it hardened: `safereach enroll {alias} "
        "--hardened`; or, if nothing on it uses hardened mode, remove the leftover "
        f"(`ssh {alias} sudo rm /etc/safereach/config.json`) and run `safereach enroll {alias}`."
    )


async def _check_sources(settings: Settings, host: HostConfig) -> list[tuple[str, str, str]]:
    """Read one line from each source through the real shim, as the agent would."""
    pool = SSHPool(settings.defaults)
    rows: list[tuple[str, str, str]] = []
    try:
        for name in sorted(host.log_sources):
            wire = "@logs " + json.dumps({"source": name, "lines": 1})
            try:
                res = await pool.run(host, wire, log_output=True)
            except SSHError as exc:
                rows.append((BAD, name, str(exc)))
                continue
            finally:
                console.tick()
            rows.append(_source_row(name, res.exit_code, res.stdout, res.stderr))
    finally:
        await pool.close()
    return rows


_LOGS_ACTIONS = ("list", "scan", "add", "remove")


def cmd_logs(args: argparse.Namespace) -> int:
    words = list(args.words)
    action = words.pop(0) if words[0] in _LOGS_ACTIONS else "list"
    if not words or len(words) > (2 if action in ("add", "remove") else 1):
        say(f"{BAD} usage: safereach logs [{'|'.join(_LOGS_ACTIONS)}] HOST [SPEC]")
        return 2
    args.host, args.spec = words[0], (words[1] if len(words) > 1 else None)
    if action in ("add", "remove") and not args.spec:
        say(f"{BAD} logs {action} needs a {'NAME=SPEC' if action == 'add' else 'NAME'}")
        return 2
    try:
        settings = load_settings(args.config)
        host = settings.host(args.host)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        say(f"{BAD} {exc}")
        return 1

    if action == "list":
        if not host.log_sources and not host.log_paths:
            say(f"{host.alias}: no log sources. Find some with `safereach logs scan {host.alias}`.")
            return 0
        width = max((len(n) for n in host.log_sources), default=4)
        for name, spec in sorted(host.log_sources.items()):
            say(
                f"  {name:<{width}}  {spec['kind']:<7} {logsources.Candidate(name, spec, '').describe()}"
            )
        for path in host.log_paths:
            say(f"  {'(path)':<{width}}  {'file':<7} {path} (tail/grep only)")
        if args.check and host.log_sources:
            say("")
            count = len(host.log_sources)
            busy(f"{host.alias}: reading one line of each log source", total=count, keep=False)
            rows = asyncio.run(_check_sources(settings, host))
            for marker, name, detail in rows:
                say(f"{marker} {name}: {detail}")
            unknown = sum(1 for _, _, detail in rows if NOT_A_SOURCE in detail)
            if unknown:
                say(policy_drift_hint(host.alias, unknown, len(rows)))
            return 1 if any(marker == BAD for marker, _, _ in rows) else 0
        return 0

    sources = dict(host.log_sources)
    ssh_argv = _admin_ssh_argv(host, host.alias, args)
    if action == "scan":
        chosen = _scan_sources(host, ssh_argv, args)
        if chosen is None:
            return 1
        sources = chosen
    elif action == "add":
        try:
            name, spec = logsources.parse_source_arg(args.spec or "")
        except Rejected as rej:
            say(f"{BAD} {rej.reason}")
            return 2
        sources[name] = spec
    elif action == "remove":
        if args.spec not in sources:
            say(f"{BAD} {host.alias} has no log source {args.spec!r}")
            return 2
        sources.pop(args.spec)

    if sources == host.log_sources:
        say(f"{OK} {host.alias}: log sources unchanged")
        return 0
    if not _apply_log_policy(host.alias, ssh_argv, sources, list(host.log_paths)):
        return 1
    path = settings.source_path or DEFAULT_CONFIG_PATH
    key = next(k for k, h in settings.hosts.items() if h is host)
    text = _set_host_log_sources(path.read_text(encoding="utf-8"), key, sources)
    hostsfile.backup(path)
    hostsfile.atomic_write(path, text)
    say(f"{OK} {host.alias}: {len(sources)} log source(s); hosts.yaml updated")
    say("   Running agents see this after a restart.")
    return 0


# --------------------------------------------------------------------------------------
# curl — which host:port pairs the agent may curl on a host
# --------------------------------------------------------------------------------------

_CURL_ACTIONS = ("list", "scan", "add", "remove")


def _host_policy_request(
    alias: str, ssh_argv: list[str], mode: str, params: dict[str, Any], args: argparse.Namespace
) -> dict[str, Any] | None:
    """Run one hostlogs mode, as root where the host's policy is root-owned; None on failure."""
    doing = "looking for listening ports" if mode == "listeners" else "updating the host's policy"
    busy(f"{alias}: {doing}")
    code, res, err = logsources.run_hostlogs(ssh_argv, mode, params, sudo=False)
    if code == 3:
        stdin_password = []
        if args.sudo_password_stdin and not sudo.has_password(ssh_argv):
            stdin_password = [sys.stdin.readline().rstrip("\r\n")]
        if not _ensure_sudo_on(alias, ssh_argv, args, stdin_password):
            return None
        busy(f"{alias}: {doing}, as root")
        code, res, err = logsources.run_hostlogs(ssh_argv, mode, params, sudo=True)
    if code != 0 or not res or not res.get("ok"):
        say(f"{BAD} {alias}: {((res or {}).get('error') or err or f'exit {code}')[-200:]}")
        return None
    return res


def cmd_curl(args: argparse.Namespace) -> int:
    try:
        return _curl(args)
    finally:
        sudo.forget_all()


def _curl(args: argparse.Namespace) -> int:
    words = list(args.words)
    action = words.pop(0) if words[0] in _CURL_ACTIONS else "list"
    editing = action in ("add", "remove")
    if not words or (editing and len(words) < 2) or (not editing and len(words) > 1):
        say(f"{BAD} usage: safereach curl \\[{'|'.join(_CURL_ACTIONS)}] HOST PORT|HOST:PORT …")
        return 2
    try:
        settings = load_settings(args.config)
        host = settings.host(words[0])
    except (FileNotFoundError, ValueError, KeyError) as exc:
        say(f"{BAD} {exc}")
        return 1
    alias, current = host.alias, list(host.curl_targets)
    denied = docker_host_deny_targets(host.docker_host)

    if action == "list":
        for target in current:
            say(f"  {target}" + ("" if ":" in target else "  (ports 80 and 443)"))
        if not current:
            say(f"{alias}: curl reaches nothing. Find ports with `safereach curl scan {alias}`.")
        return 0

    wanted: list[str] = []
    try:
        for word in words[1:]:
            wanted += curltargets.parse_target(word)
    except Rejected as rej:
        say(f"{BAD} {rej.render()}")
        return 2

    ssh_argv = _admin_ssh_argv(host, alias, args)
    if action == "scan":
        facts = _host_policy_request(alias, ssh_argv, "listeners", {}, args)
        if facts is None:
            return 1
        items, skipped = curltargets.build_listeners(facts, current, denied)
        if args.no_prompt or args.sudo_password_stdin or not sys.stdin.isatty():
            say(curltargets.render_list(alias, items, skipped))
            say(f"   Nothing changed. Permit one with `safereach curl add {alias} PORT`.")
            return 0
        wanted = curltargets.choose(alias, items, skipped, ask=_ask, show=say)

    if action == "remove":
        missing = [t for t in wanted if t not in current]
        # A bare port means both loopback names; one of them being absent is fine.
        if len(missing) == len(wanted):
            say(f"{BAD} {alias} has no curl target {', '.join(words[1:])}")
            return 2
        targets = [t for t in current if t not in wanted]
    else:
        blocked = [t for t in wanted if curltargets.denied_target(t, denied)]
        if blocked:
            say(f"{BAD} {', '.join(blocked)} is the Docker API on {alias} and is never permitted")
            return 2
        targets = current + [t for t in dict.fromkeys(wanted) if t not in current]
    if targets == current:
        say(f"{OK} {alias}: curl targets unchanged")
        return 0

    # Work out the hosts.yaml edit before touching the host, so a file this cannot edit
    # leaves both sides as they were.
    path = settings.source_path or DEFAULT_CONFIG_PATH
    key = next(k for k, h in settings.hosts.items() if h is host)
    try:
        text = hostsfile.set_field(
            path.read_text(encoding="utf-8"), key, "curl_targets", curltargets.yaml_line(targets)
        )
    except RuntimeError as exc:
        say(f"{BAD} {exc}")
        return 1
    # A client-only host has no shim and so no policy of its own; hosts.yaml is all there is.
    if host.shim_required(settings.defaults):
        res = _host_policy_request(alias, ssh_argv, "curl", {"curl_targets": targets}, args)
        if res is None:
            return 1
        lost = [t for t in res.get("previous") or [] if t not in current and t not in targets]
        if lost:
            say(
                f"{WARN} {alias}: the host also permitted {', '.join(lost)}, which hosts.yaml did "
                "not list; it no longer does"
            )
    hostsfile.backup(path)
    hostsfile.atomic_write(path, text)
    say(f"{OK} {alias}: curl may now reach {', '.join(targets) or 'nothing'}; hosts.yaml updated")
    say("   Running agents see this after a restart.")
    return 0


_TOOLS_ACTIONS = ("list", "add", "remove")
_TOOLS_USAGE = "usage: safereach tools HOST | tools add|remove HOST TOOL… | tools add --all TOOL…"


def cmd_tools(args: argparse.Namespace) -> int:
    try:
        return _tools(args)
    finally:
        sudo.forget_all()


def _tools(args: argparse.Namespace) -> int:
    # `--all` takes words only because argparse will not read positionals on both sides of it.
    every = args.all is not None
    words = [*args.words, *(args.all or [])]
    action = words.pop(0) if words and words[0] in _TOOLS_ACTIONS else "list"
    editing = action in ("add", "remove")
    alias = None if every or not words else words.pop(0)
    if (alias is None and not every) or editing != bool(words):
        say(f"{BAD} {_TOOLS_USAGE}")
        return 2
    try:
        settings = load_settings(args.config)
        hosts = list(settings.hosts.values()) if alias is None else [settings.host(alias)]
    except (FileNotFoundError, ValueError, KeyError) as exc:
        say(f"{BAD} {exc}")
        return 1

    spec = load_command_spec()
    if not editing:
        for host in hosts:
            allowed = effective_allow(host.allow or DEFAULT_ALLOW)
            say(f"{host.alias} permits: {', '.join(sorted(allowed & set(spec)))}")
            say(f"   can be added: {', '.join(sorted(set(spec) - allowed)) or 'nothing'}")
        return 0

    wanted = [t for w in words for t in (DEFAULT_ALLOW if w == "defaults" else [w])]
    unknown = [t for t in wanted if t not in spec]
    if unknown:
        say(f"{BAD} safereach has no rules for {', '.join(unknown)}, so it cannot be permitted")
        say(f"   it knows: {', '.join(sorted(spec))}")
        return 2
    failed = [h.alias for h in hosts if not _edit_tools(settings, h, action, wanted, args)]
    if failed and len(hosts) > 1:
        say(f"{BAD} not changed: {', '.join(failed)}")
    if "kubectl" in wanted and action == "add" and len(failed) < len(hosts):
        say(
            "   kubectl uses ~/.kube/config of the account safereach connects as. Give it one "
            "whose role cannot read secrets: that role is the real limit, not this list."
        )
    return 1 if failed else 0


def _edit_tools(
    settings: Settings, host: HostConfig, action: str, wanted: list[str], args: argparse.Namespace
) -> bool:
    """Change one host's tool list, on the host first and then in hosts.yaml."""
    alias, current = host.alias, list(host.allow or DEFAULT_ALLOW)
    if action == "add":
        tools = current + [t for t in dict.fromkeys(wanted) if t not in current]
    else:
        # `grep` implies `zgrep`, so removing one alone would change nothing.
        kept = [t for t in current if t not in wanted]
        implied = sorted(effective_allow(kept) & set(wanted))
        if implied:
            say(f"{BAD} {alias}: {', '.join(implied)} comes with grep; remove grep as well")
            return False
        tools = kept
        if not tools:
            say(f"{BAD} {alias}: that would leave no tools; use `safereach unenroll {alias}`")
            return False
    if tools == current and host.allow:
        say(f"{OK} {alias}: tools unchanged")
        return True

    # As for curl: settle the hosts.yaml edit before touching the host.
    path = settings.source_path or DEFAULT_CONFIG_PATH
    key = next(k for k, h in settings.hosts.items() if h is host)
    try:
        text = hostsfile.set_field(
            path.read_text(encoding="utf-8"), key, "allow", _allow_line(tools)
        )
    except RuntimeError as exc:
        say(f"{BAD} {exc}")
        return False
    if host.shim_required(settings.defaults):
        ssh_argv = _admin_ssh_argv(host, alias, args)
        res = _host_policy_request(alias, ssh_argv, "tools", {"allow": tools}, args)
        if res is None:
            return False
        lost = [t for t in res.get("previous") or [] if t not in current and t not in tools]
        if lost:
            say(
                f"{WARN} {alias}: the host also permitted {', '.join(lost)}, which hosts.yaml did "
                "not list; it no longer does"
            )
    hostsfile.backup(path)
    hostsfile.atomic_write(path, text)
    say(f"{OK} {alias}: the agent may now run {', '.join(sorted(tools))}; hosts.yaml updated")
    say("   Running agents see this after a restart.")
    return True


# --------------------------------------------------------------------------------------
# provision / shim-update
# --------------------------------------------------------------------------------------

REMOTE_SETUP = r"""set -eu
DIAG_USER="{user}"
SHIM=/usr/local/bin/safereach-shim
CONF_DIR=/etc/safereach

if ! id -u "$DIAG_USER" >/dev/null 2>&1; then
  useradd -r -m -s /bin/bash "$DIAG_USER"
  echo "created user $DIAG_USER"
fi

# These two groups are what make the host legible at all. Without systemd-journal,
# journalctl returns only this user's own entries, which is effectively nothing; adm
# covers /var/log/syslog, auth.log and nginx logs. The docker group is deliberately NOT
# added — it is root-equivalent, which is why DOCKER_HOST points at a read-only proxy.
for grp in systemd-journal adm; do
  if getent group "$grp" >/dev/null 2>&1; then
    usermod -aG "$grp" "$DIAG_USER"
  fi
done

UPLOAD_DIR="{upload_dir}"
install -o root -g root -m 0755 "$UPLOAD_DIR/safereach-shim" "$SHIM"
mkdir -p "$CONF_DIR"
chmod 0755 "$CONF_DIR"
# Group-readable only: the policy holds the HMAC key for the secret digests.
install -o root -g "$DIAG_USER" -m 0640 "$UPLOAD_DIR/config.json" "$CONF_DIR/config.json"
rm -rf "$UPLOAD_DIR"

# --- sudoers: only the enabled recipes, exact match, no wildcards --------------------
rm -f /etc/sudoers.d/safereach
{sudoers_block}

{sshd_match}

HOME_DIR=$(getent passwd "$DIAG_USER" | cut -d: -f6)
mkdir -p "$HOME_DIR/.ssh"
touch "$HOME_DIR/.ssh/authorized_keys"
# Replace any previous entry for this key rather than appending a duplicate.
grep -v 'safereach-shim' "$HOME_DIR/.ssh/authorized_keys" > "$HOME_DIR/.ssh/authorized_keys.new" || true
cat >> "$HOME_DIR/.ssh/authorized_keys.new" <<'AUTHKEY'
{authkey}
AUTHKEY
mv "$HOME_DIR/.ssh/authorized_keys.new" "$HOME_DIR/.ssh/authorized_keys"
chown -R "$DIAG_USER":"$DIAG_USER" "$HOME_DIR/.ssh"
chmod 700 "$HOME_DIR/.ssh"
chmod 600 "$HOME_DIR/.ssh/authorized_keys"

touch /var/log/safereach.jsonl
chown "$DIAG_USER" /var/log/safereach.jsonl
chmod 0640 /var/log/safereach.jsonl

echo "shim version: $($SHIM --version)"
echo "groups: $(id -nG "$DIAG_USER")"
"""

AUTHKEY_OPTS = (
    'command="/usr/local/bin/safereach-shim",no-port-forwarding,no-agent-forwarding,'
    "no-pty,no-X11-forwarding,no-user-rc"
)


def _build_shim() -> tuple[Path, str]:
    """Build the shim into a temp file and return its path and fingerprint.

    Built from the installed package's own sources, never from a repo checkout or a
    pre-built artifact: 0.1.0 and 0.1.1 shipped without either, so every enrolment from a
    `uvx` install failed. Assembling it here means the wheel that runs the server is the
    wheel that produces the shim, and the two fingerprints cannot disagree.
    """
    out = Path(tempfile.mkdtemp(prefix="safereach-shim-")) / "safereach-shim"
    try:
        version = shimbuild.write(out)
    except (RuntimeError, SyntaxError, FileNotFoundError) as exc:
        raise RuntimeError(f"shim build failed: {exc}") from exc
    return out, version


def cmd_shim_build(args: argparse.Namespace) -> int:
    """Write the shim to a file without deploying it.

    For hosts configured by hand or by configuration management, and for the release
    smoke test that proves the published wheel can still produce a working shim.
    """
    try:
        if args.print_version:
            print(shimbuild.build()[1])
            return 0
        out = Path(args.out).expanduser()
        version = shimbuild.write(out)
    except (RuntimeError, SyntaxError, FileNotFoundError) as exc:
        say(f"{BAD} shim build failed: {exc}")
        return 1
    say(f"{OK} wrote {out} (fingerprint {version})")
    return 0


def _shim_config(host: HostConfig, settings: Settings) -> dict[str, Any]:
    """The host's own policy file.

    Deliberately host-local: what this server believes about a host is irrelevant to what
    the host permits. A compromised server cannot widen a host's allowlist by sending a
    different config, because it never sends one.
    """
    return {
        "allow": sorted(host.allow),
        "curl_targets": sorted(host.curl_targets),
        "docker_host": host.docker_host,
        "command_timeout": host.timeout(settings.defaults),
        "max_output_bytes": host.max_bytes(settings.defaults),
        "max_log_output_bytes": host.max_log_bytes(settings.defaults),
        "log_path_prefixes": list(host.log_paths),
        "log_sources": dict(host.log_sources),
        "elevated": {
            name: ELEVATED_RECIPES[name] for name in host.elevated if name in ELEVATED_RECIPES
        },
    }


def _ssh_base(args: argparse.Namespace, host: HostConfig, settings: Settings) -> list[str]:
    port = host.ssh_port(settings.defaults)
    return [*ssh_command(), "-p", str(port), f"{args.admin_user}@{host.hostname}"]


def _provision_target(
    host: HostConfig, settings: Settings, args: argparse.Namespace
) -> tuple[str, int, str, str] | str:
    """``(hostname, port, admin user, diag user)`` for provision, or why it cannot run.

    An ssh-config entry has no hostname or user of its own (both None in hosts.yaml), so
    they come from ``ssh -G``; 0.5.2 interpolated them as the string "None" and planned
    to create a user called None. The diag account is never the admin's own account.
    """
    from . import discovery

    if host.uses_ssh_config and host.ssh_config_host:
        r = discovery.resolve_alias(host.ssh_config_host)
        hostname, port, admin = r.hostname, r.port, r.user
        default_diag = "diag"
    else:
        hostname, port, admin = host.hostname, host.ssh_port(settings.defaults), args.admin_user
        default_diag = host.user if host.user and host.user != admin else "diag"
    diag = args.diag_user or default_diag
    missing = [
        what
        for what, value in (("address", hostname), ("admin user", admin), ("diag user", diag))
        if not value or str(value) == "None"
    ]
    if missing:
        return f"could not resolve the {' and '.join(missing)} for {host.alias}"
    if diag == admin:
        return (
            f"the diag account would be {diag!r}, your own admin account; "
            "pass --diag-user with a dedicated name (default: diag)"
        )
    return str(hostname), int(port or 22), str(admin), str(diag)


def cmd_provision(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    try:
        host = settings.host(args.host)
    except KeyError as exc:
        say(f"{BAD} {exc}")
        return 2

    target = _provision_target(host, settings, args)
    if isinstance(target, str):
        say(f"{BAD} {target}. Nothing was changed.")
        return 2
    hostname, port_n, admin, diag = target

    if host.uses_ssh_config and host.ssh_config_host:
        # One implementation: an ssh-config host is provisioned exactly as
        # `enroll <alias> --hardened` would do it, through the same alias, and its
        # hosts.yaml entry is replaced (merged) with the hardened connection.
        say(f"About to provision {host.alias} ({admin}@{hostname}:{port_n}) via ssh alias")
        say(f"{host.ssh_config_host!r}, as `enroll {host.ssh_config_host} --hardened` would:")
        say(f"  - create unprivileged user {diag!r}, add to systemd-journal and adm")
        say("  - install /usr/local/bin/safereach-shim and /etc/safereach/config.json")
        say("  - read-only docker proxy, exact-match sudoers, sshd Match block")
        say(f"  - remove the old plain-mode key line and shim from {admin!r}, if any")
        say(f"  - update {host.alias!r} in hosts.yaml to connect as {diag!r}")
        say("")
        if args.dry_run:
            return 0
        if not args.yes:
            say(
                "This modifies a remote host. Re-run with --yes to proceed (or --dry-run to inspect)."
            )
            return 1
        enroll_args = build_parser().parse_args(
            [
                *(["--config", str(settings.source_path)] if settings.source_path else []),
                "enroll",
                host.ssh_config_host,
                "--hardened",
                "--name",
                host.alias,
                "--diag-user",
                diag,
                "--no-discover",
                *(["--no-prompt"] if not sys.stdin.isatty() else []),
                *(["--sudo-password-stdin"] if args.sudo_password_stdin else []),
                *[
                    a
                    for e in sorted(host.elevated)
                    if e in ELEVATED_RECIPES
                    for a in ("--elevated", e)
                ],
            ]
        )
        return cmd_enroll(enroll_args)

    host = host.model_copy(update={"user": diag})
    pub = Path(str(host.expanded_key()) + ".pub")
    if not pub.is_file():
        say(f"{BAD} public key {pub} not found (expected alongside the private key)")
        return 1

    authkey = f"{AUTHKEY_OPTS} {pub.read_text(encoding='utf-8').strip()}"

    def render_script(upload_dir: str) -> str:
        return REMOTE_SETUP.format(
            user=host.user,
            authkey=authkey,
            upload_dir=upload_dir,
            sudoers_block=_sudoers_block(sorted(host.elevated)),
            sshd_match=SSHD_MATCH_SNIPPET,
        )

    script = render_script("/tmp/safereach.XXXXXX")
    conf = json.dumps(_shim_config(host, settings), indent=2)

    say(f"About to provision {host.alias} ({host.hostname}) as admin user {args.admin_user!r}:")
    say(f"  - create unprivileged user {host.user!r}, add to systemd-journal and adm")
    say("  - install /usr/local/bin/safereach-shim")
    say("  - write /etc/safereach/config.json (root:diag 0640)")
    say("  - pin the diag key to a forced command in authorized_keys")
    say("  - write an exact-match sudoers entry for enabled recipes only")
    say("  - add an sshd Match block for the diag user (validated before reload)")
    say("")
    if args.dry_run:
        say("--- remote script ---")
        say(script)
        say("--- /etc/safereach/config.json ---")
        say(conf)
        return 0
    if not args.yes:
        say("This modifies a remote host. Re-run with --yes to proceed (or --dry-run to inspect).")
        return 1

    try:
        shim_path, expected = _build_shim()
    except RuntimeError as exc:
        say(f"{BAD} {exc}")
        return 1

    if not _host_python_ok(host.alias, _ssh_base(args, host, settings), system=True):
        return 1

    port = str(host.ssh_port(settings.defaults))
    target = f"{args.admin_user}@{host.hostname}"

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        fh.write(conf)
        conf_path = Path(fh.name)

    # Plain lines, not `busy`: this route lets ssh ask for a password.
    say(f"   {host.alias}: uploading the shim and its policy…")
    try:
        upload_dir = _remote_tmpdir(_ssh_base(args, host, settings))
        if upload_dir is None:
            say(f"{BAD} could not create a temporary directory on the host")
            return 1
        failure = _upload([*scp_command(), "-P", port], target, shim_path, conf_path, upload_dir)
        if failure:
            say(f"{BAD} scp failed: {failure}")
            return 1

        say(f"   {host.alias}: creating the account and installing the shim…")
        proc = subprocess.run(
            [*_ssh_base(args, host, settings), "sudo", "-n", "bash", "-s"],
            input=render_script(upload_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        say(proc.stdout.strip())
        if proc.returncode != 0:
            say(f"{BAD} remote setup failed: {proc.stderr.strip()}")
            return 1
    finally:
        conf_path.unlink(missing_ok=True)

    say(f"\n{OK} provisioned {host.alias} (expected fingerprint {expected})")
    say("   Verify with: safereach doctor")
    return 0


def _read_stdin_password(args: argparse.Namespace) -> None:
    """--sudo-password-stdin: read the line now, before any ssh can inherit stdin."""
    args.stdin_password = []
    if getattr(args, "sudo_password_stdin", False):
        args.stdin_password.append(sys.stdin.readline().rstrip("\r\n"))


def cmd_shim_update(args: argparse.Namespace) -> int:
    _read_stdin_password(args)
    try:
        return _cmd_shim_update(args)
    finally:
        sudo.forget_all()


def _cmd_shim_update(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    if args.all:
        hosts = list(settings.hosts.values())
    elif args.host:
        try:
            hosts = [settings.host(args.host)]
        except KeyError as exc:
            say(f"{BAD} {exc}")
            return 2
    else:
        say(f"{BAD} name a host or pass --all")
        return 2

    try:
        shim_path, expected = _build_shim()
    except RuntimeError as exc:
        say(f"{BAD} {exc}")
        return 1
    say(f"built shim, fingerprint {expected}")

    failures = 0
    for host in hosts:
        if not args.force:
            # Never replace a shim this version does not know with an older one: that
            # host was most likely updated by a newer safereach.
            busy(f"{host.alias}: checking which shim it runs")
            try:
                current, _code = asyncio.run(_probe_one(settings, host))
            except SSHError:
                current = None
            if current and fingerprints.classify(current, expected) == "unknown":
                say(
                    f"{BAD} {host.alias}: the host runs shim {current}, which this safereach "
                    f"{__version__} does not know — most likely a newer release. Not "
                    "downgrading it. Update this machine (`uvx safereach@latest install`), "
                    "or pass --force to push this version's shim anyway."
                )
                failures += 1
                continue
        ok, detail = _update_shim(host, settings, args, shim_path, expected)
        say(f"{OK if ok else BAD} {host.alias}: {detail}")
        failures += not ok
    return 1 if failures else 0


#: Replaces whichever shim(s) the host has, from the copy arriving on stdin. A plain
#: enrolment's shim lives in the account's own ~/.local/bin and needs no root; a hardened
#: one is root-owned in /usr/local/bin. 0.5.0's `shim-update` only knew the second, so
#: on a plain host it tried `sudo` against the wrong file — and, for a host resolved
#: through ~/.ssh/config, connected to `user@None` before even getting that far.
SHIM_UPDATE_SCRIPT = r"""set -eu
d=$(mktemp -d /tmp/safereach.XXXXXX)
trap 'rm -rf "$d"' EXIT
cat > "$d/safereach-shim"
updated=""
if [ -e "$HOME/.local/bin/safereach-shim" ]; then
    install -m 0755 "$d/safereach-shim" "$HOME/.local/bin/safereach-shim"
    updated="$updated user"
fi
if [ -e /usr/local/bin/safereach-shim ]; then
    if sudo -n install -o root -g root -m 0755 "$d/safereach-shim" /usr/local/bin/safereach-shim 2>/dev/null; then
        updated="$updated root"
    else
        echo "ROOT_NEEDS_SUDO=1"
    fi
fi
echo "UPDATED=$updated"
"""


#: Installs the root-owned shim; run under `sudo -S` (see safereach.sudo) when sudo wants
#: a password. The shim travels base64-encoded inside the script, because stdin carries
#: the password and the script itself.
ROOT_SHIM_SCRIPT = r"""set -eu
d=$(mktemp -d /tmp/safereach.XXXXXX)
trap 'rm -rf "$d"' EXIT
base64 -d > "$d/safereach-shim" <<'SHIMB64'
{b64}
SHIMB64
install -o root -g root -m 0755 "$d/safereach-shim" /usr/local/bin/safereach-shim
echo "ROOT_UPDATED=1"
"""


def _update_shim(
    host: HostConfig,
    settings: Settings,
    args: argparse.Namespace,
    shim_path: Path,
    expected: str,
) -> tuple[bool, str]:
    """Install a fresh shim on one host and PROVE it took; return ``(ok, detail)``.

    Reaches the host with the operator's own access (the enrolled key can only run the
    shim), by the same route `unenroll` uses. Success is decided by the enrolled key
    answering with the new fingerprint, not by the copy step exiting 0 — a copy into a
    path the forced command does not run is exactly how 0.5.0 left hosts stale.
    """
    ssh_argv = _admin_ssh_argv(host, host.alias, args)
    busy(f"{host.alias}: installing the new shim")
    try:
        proc = subprocess.run(
            [*ssh_argv, f"bash -c {shlex.quote(SHIM_UPDATE_SCRIPT)}"],
            input=shim_path.read_bytes(),
            capture_output=True,
            check=False,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        return False, "timed out reaching the host as an administrator"
    out = proc.stdout.decode("utf-8", "replace")
    info = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()
        return (
            False,
            f"could not reach the host as an administrator: {err[-200:] or 'exit ' + str(proc.returncode)}",
        )
    if not info.get("UPDATED", "").strip() and not info.get("ROOT_NEEDS_SUDO"):
        return False, (
            "no safereach-shim found to update — this host is not enrolled; "
            f"run `safereach enroll {host.ssh_config_host or host.alias}`"
        )

    updated = info["UPDATED"].strip() if info.get("UPDATED", "").strip() else ""
    root_failed = ""
    if info.get("ROOT_NEEDS_SUDO"):
        # The root-owned (hardened) shim needs sudo, and `sudo -n` was refused: ask for
        # the password, as `enroll --hardened` does, and install it under `sudo -S`.
        if _ensure_sudo_on(
            host.alias,
            ssh_argv,
            args,
            getattr(args, "stdin_password", []),
            known_needed=True,
        ):
            busy(f"{host.alias}: installing the new shim as root")
            root = sudo.run(
                ssh_argv,
                "bash -s",
                ROOT_SHIM_SCRIPT.format(b64=base64.b64encode(shim_path.read_bytes()).decode()),
                timeout=120,
            )
            if root.returncode == 0 and "ROOT_UPDATED=1" in root.stdout:
                updated = f"{updated} root".strip()
            else:
                root_failed = (root.stderr or root.stdout).strip()[-160:] or "failed"
        else:
            root_failed = "no sudo"

    busy(f"{host.alias}: checking the new shim with the enrolled key")
    try:
        version, _code = asyncio.run(_probe_one(settings, host))
    except SSHError as exc:
        return False, f"shim copied, but the enrolled key could not connect: {exc}"
    if version == expected:
        return (True, f"updated to {expected} ({updated}), verified with the enrolled key")
    hint = ""
    if root_failed == "no sudo":
        hint = (
            " — its shim is root-owned and sudo needs a password: run in a terminal, "
            "or pass --sudo-password-stdin"
        )
    elif root_failed:
        hint = f" — installing the root-owned shim failed: {root_failed}"
    return False, f"enrolled key still reports {version or 'no shim'}, expected {expected}{hint}"


async def _probe_one(settings: Settings, host: HostConfig) -> tuple[str | None, int]:
    pool = SSHPool(settings.defaults)
    try:
        return await pool.shim_probe(host)
    finally:
        await pool.close()


# --------------------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------------------


#: The listing argparse generates is ungrouped and alphabetical-ish: it tells a reader
#: the commands exist, not which one to run first. This is written by hand instead, with
#: the three commands that get someone working at the top.
HELP_EPILOG = """\
quick start
  safereach setup               set up your servers and your agents
  safereach update              move everything to the newest release
  safereach doctor              check that it all works

setting up servers
  enroll                        add hosts over your existing SSH access (no sudo)
  discover                      show what is reachable, changing nothing
  provision                     create a dedicated unprivileged account on a host
  rename                        give a host a friendlier name (local, no re-enrol)
  logs                          a host's log sources: list, scan for more, add, remove
  unenroll                      take a host out: remove everything enrolment installed
  shim-update                   redeploy the remote validator after a spec change
  shim-build                    write the remote validator to a file, no deploy

connecting agents
  install                       register with your agents, then update stale hosts
  uninstall                     remove that registration

checking and debugging
  hosts                         list configured hosts with their addresses
  doctor                        verify config, keys, connectivity, shim versions
  validate                      test a command against the allowlist, offline
  init                          write a starter hosts.yaml

  safereach <command> --help    details for any command

With no arguments safereach runs as an MCP server over stdio. That is how agents
launch it; you rarely need to run it that way yourself.
"""

#: Per-command descriptions, applied after the parsers are built.
#:
#: Kept as data rather than threaded through ten `add_parser` calls: the descriptions are
#: prose that wants editing, and the call sites are already dense with arguments.
SUBCOMMAND_DESCRIPTIONS = {
    "setup": "Set up your servers and your agents, in one go.\n\nLists the servers in ~/.ssh/config you can already reach and asks which to\nuse, enrols them over your existing SSH access (no sudo), then registers\nSafeReach with every AI agent on this machine. Safe to run again; name a\nserver to add it later.\n\nFor a production server add --hardened (needs sudo there, once).",
    "update": "Move everything to the newest release, in one go.\n\nFinds the newest release on PyPI, moves every agent that already uses\nSafeReach to it, and updates every host still on an older shim. Asks before\nit permits any new command on a host.",
    "init": "Write a starter hosts.yaml you can edit by hand.\n\nMost people do not need this — `enroll` writes the file for you.",
    "install": "Register safereach with your AI agents.\n\nDetects Claude Code, Claude Desktop, Codex, Cursor, Windsurf, VS Code, Zed\nand Gemini CLI, and merges into each config without disturbing any other MCP\nservers you have. Safe to re-run.\n\nThen checks every host in hosts.yaml and updates any still on an older shim,\nas `doctor --fix` would (asking for a sudo password where needed). A host on a\nnewer shim is never touched. --no-host-update only reports; --no-host-check\nleaves the hosts alone.",
    "uninstall": "Remove safereach's registration from your agents.\n\nRemoves only safereach's own entry; other MCP servers are untouched.",
    "enroll": "Set up hosts over the SSH access you already have. No sudo needed.\n\nGenerates a dedicated keypair, installs the remote validator, and pins the key\nto a forced command so it can invoke nothing else. Your existing\nauthorized_keys entries are left alone.\n\nAdd --hardened to also create an unprivileged account with read-only Docker\naccess (needs sudo on the target, once).",
    "discover": "Show which servers in ~/.ssh/config you can reach with your existing keys.\n\nRead-only: changes nothing locally or remotely. Useful before `enroll`.",
    "unenroll": "Take a host out of safereach.\n\nRemoves everything enrolment installed — our key line, the shim and policy,\nand in hardened mode the sshd drop-in, sudoers entry, docker proxy and the\ndiag account's key — then PROVES the enrolled key no longer authenticates\nbefore dropping the host from hosts.yaml. The diag account and the host audit\nlog are kept unless --remove-user / --purge-log say otherwise: the log is the\nrecord of what the agent did, and removal is when someone may want it.",
    "rename": "Give a host a friendlier name than the one discovery produced.\n\nPurely local — the remote host never knew the name, so nothing needs\nre-enrolling. The stable id is preserved, so audit history stays joined.",
    "validate": "Check whether a command would be allowed, without connecting to anything.\n\nShows the exact string that would run, including flags safereach injects.\nUseful when extending config/commands.yaml.",
    "hosts": "List every configured host: alias, address, user, port, mode and description.\n\nReads hosts.yaml only — no network, works offline. The MCP tool `list_hosts`\ndeliberately hides addresses from the agent; this is the operator's view.\nAdd --json for a machine-readable list on stdout.",
    "doctor": "Verify config, key permissions, host reachability, and whether each host's\nremote validator matches this version.\n\nThe first thing to run when an agent reports something odd.",
    "provision": "Create a dedicated unprivileged account on a host, using your admin access.\n\nStronger than plain `enroll`: the account has no sudo and is not in the docker\ngroup, so it is a second barrier behind the command allowlist.",
    "shim-update": "Rebuild the remote validator and redeploy it.\n\nRun after changing config/commands.yaml. Hosts running an older copy are\nrefused rather than silently allowed to use a stale allowlist.",
    "shim-build": "Write the remote validator (safereach-shim) to a file without deploying it.\n\nFor hosts you configure by hand or through configuration management, and\nfor checking that this install can produce a shim at all. The fingerprint\nprinted is the one the server will expect every host to report.",
}


COMMAND_GROUPS: list[tuple[str, list[tuple[str, str]]]] = [
    (
        "Start here",
        [
            ("setup", "set up your servers and your agents"),
            ("update", "move your agents and hosts to the newest release"),
        ],
    ),
    (
        "Setting up servers",
        [
            ("enroll", "add hosts over your existing SSH access (no sudo)"),
            ("discover", "show what is reachable, changing nothing"),
            ("provision", "create a dedicated unprivileged account on a host"),
            ("rename", "give a host a friendlier name (local, no re-enrol)"),
            ("unenroll", "take a host out: remove everything enrolment installed"),
            ("tools", "choose which commands the agent may run on a host"),
            ("logs", "choose which logs the agent may read on a host"),
            ("curl", "choose which ports the agent may curl on a host"),
            ("shim-update", "redeploy the remote validator after a spec change"),
            ("shim-build", "write the remote validator to a file, no deploy"),
        ],
    ),
    (
        "Connecting agents",
        [
            ("install", "register with your agents, then update stale hosts"),
            ("uninstall", "remove that registration"),
        ],
    ),
    (
        "Checking and debugging",
        [
            ("hosts", "list configured hosts with their addresses"),
            ("doctor", "verify config, keys, connectivity, shim versions"),
            ("validate", "test a command against the allowlist, offline"),
            ("init", "write a starter hosts.yaml"),
        ],
    ),
]


def print_rich_help() -> None:
    """Draw the top-level help as grouped tables.

    argparse renders one flat alphabetical list, which says the commands exist but not
    which to run first — the only question a new user has. Grouping by task, with a
    quickstart above it, answers that in the first five lines.
    """
    console.print()
    console.print(
        "[heading]SafeReach[/heading] [muted]— read-only production diagnostics over SSH, for AI agents[/muted]"
    )
    console.print()
    console.print(
        "  Gives an agent a read-only view of your servers — logs, services, disk,\n"
        "  containers, endpoints — while making destructive commands and secret\n"
        "  disclosure [bold]structurally impossible[/bold] rather than merely discouraged.",
        style="",
    )
    console.print()

    quick = status_table("", "", title="Quick start")
    for cmd, what in [
        ("safereach setup", "set up your servers and your agents"),
        ("safereach update", "move everything to the newest release"),
        ("safereach doctor", "check that it all works"),
    ]:
        quick.add_row(f"[cmd]{runnable(cmd)}[/cmd]", f"[muted]{what}[/muted]")
    console.print(quick)

    prog = f"uvx safereach@{__version__}" if is_ephemeral() else "safereach"
    for title, rows in COMMAND_GROUPS:
        table = status_table("", "", title=title)
        for cmd, what in rows:
            table.add_row(f"[cmd]{cmd}[/cmd]", f"[muted]{what}[/muted]")
        console.print(table)

    console.print(f"  [cmd]{prog} <command> --help[/cmd]   [muted]details for any command[/muted]")
    console.print(
        "\n  [muted]With no arguments safereach runs as an MCP server over stdio — how agents\n"
        "  launch it. You rarely need to run it that way yourself.[/muted]\n"
    )


def _describe_subcommands(sub: argparse._SubParsersAction) -> None:
    """Give each subcommand its own --help text, and hide the flat list.

    argparse's generated listing is alphabetical-ish with no grouping — it says which
    commands exist but not which to run first. Clearing `_choices_actions` removes it so
    the hand-grouped epilog is the only listing, while `safereach <cmd> --help` gains the
    description it never had (`help=` only ever fed the parent's list).
    """
    for name, description in SUBCOMMAND_DESCRIPTIONS.items():
        parser = sub.choices.get(name)
        if parser is not None:
            parser.description = description
            parser.formatter_class = argparse.RawDescriptionHelpFormatter
    sub._choices_actions.clear()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safereach",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Read-only production diagnostics over SSH, for AI agents.\n\n"
            "Gives an agent a read-only view of your servers — logs, services, disk,\n"
            "containers, endpoints — while making destructive commands and secret\n"
            "disclosure structurally impossible rather than merely discouraged."
        ),
        epilog=HELP_EPILOG,
    )
    parser.add_argument("--config", help="path to hosts.yaml")
    parser.add_argument("--version", action="version", version=f"safereach {__version__}")
    sub = parser.add_subparsers(dest="cmd", metavar="<command>")

    from . import easy

    p = sub.add_parser("setup", help="set up your servers and your agents")
    p.add_argument("hosts", nargs="*", help="ssh aliases or user@server (default: ask)")
    p.add_argument(
        "--hardened",
        action="store_true",
        help="use a dedicated unprivileged account on the host (needs sudo there, once)",
    )
    p.add_argument(
        "-y", "--yes", action="store_true", help="ask nothing; use every server you can reach"
    )
    p.set_defaults(func=easy.cmd_setup)

    p = sub.add_parser("update", help="move your agents and hosts to the newest release")
    p.add_argument(
        "-y", "--yes", action="store_true", help="ask nothing; new commands stay off on hosts"
    )
    p.set_defaults(func=easy.cmd_update)

    p = sub.add_parser("init", help="scaffold hosts.yaml")
    p.add_argument("--path")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("install", help="register this server with your agents")
    p.add_argument("agents", nargs="*", help=f"one or more of: {', '.join(sorted(ad.ADAPTERS))}")
    p.add_argument("--all", action="store_true", help="every detected agent")
    p.add_argument("--list", action="store_true", help="show detected agents and exit")
    p.add_argument(
        "--launcher",
        choices=["auto", "uvx", "script"],
        default="auto",
        help="how agents start the server: uvx (portable, default when available) "
        "or the installed console script",
    )
    p.add_argument(
        "--unpinned",
        action="store_true",
        help="register `uvx safereach` without a version pin (not recommended)",
    )
    p.add_argument(
        "--no-host-update",
        action="store_true",
        help="only report hosts still on an older shim; do not update them",
    )
    p.add_argument(
        "--no-host-check",
        action="store_true",
        help="leave the hosts alone entirely: no check, no update",
    )
    p.add_argument(
        "--via", metavar="SSH_ALIAS", help="host update: ssh_config alias with admin access"
    )
    p.add_argument(
        "--admin-user",
        default=os.environ.get("USER", "root"),
        help="host update: account used as admin@hostname when no alias resolves to the host",
    )
    p.add_argument(
        "--sudo-password-stdin",
        action="store_true",
        help="host update: a root-owned shim behind a sudo that needs a password; read it "
        "from the first line of stdin instead of prompting",
    )
    p.add_argument(
        "--force",
        action="store_true",
        help="also repoint an agent registered to a NEWER version (a downgrade)",
    )
    p.set_defaults(func=cmd_install, remove=False)

    p = sub.add_parser("uninstall", help="remove this server's registration")
    p.add_argument("agents", nargs="*")
    p.add_argument("--all", action="store_true")
    p.add_argument("--list", action="store_true")
    p.add_argument("--launcher", choices=["auto", "uvx", "script"], default="auto")
    p.add_argument("--unpinned", action="store_true")
    p.set_defaults(
        func=cmd_install, remove=True, force=False, no_host_check=True, no_host_update=True
    )

    p = sub.add_parser(
        "enroll",
        help="set up hosts over your existing SSH access (no sudo) — the recommended path",
    )
    p.add_argument("hosts", nargs="*", help="aliases to enroll")
    p.add_argument("--all", action="store_true", help="every reachable host in ~/.ssh/config")
    p.add_argument("--out", help="where to write hosts.yaml (merged into if it exists)")
    p.add_argument(
        "--replace",
        action="store_true",
        help="rewrite hosts.yaml with only the hosts in this run, instead of merging; "
        "also allows re-enrolling a hardened host without --hardened",
    )
    p.add_argument("--name", help="name for a single-host enrolment")
    p.add_argument("--names", metavar="FILE", help="apply names from a YAML file")
    p.add_argument(
        "--no-prompt",
        action="store_true",
        help="take the suggested names without asking (implied when not a TTY)",
    )
    p.add_argument(
        "--elevated",
        action="append",
        default=[],
        choices=sorted(ELEVATED_RECIPES),
        help="enable a named privileged read (repeatable); requires passwordless sudo on the host",
    )
    p.add_argument(
        "--hardened",
        action="store_true",
        help="create a dedicated unprivileged user with read-only docker (needs sudo on the host)",
    )
    p.add_argument("--diag-user", default="diag", help="account name for --hardened")
    p.add_argument(
        "--sudo-password-stdin",
        action="store_true",
        help="--hardened on a host whose sudo needs a password: read it from the first "
        "line of stdin instead of prompting (it is never put in argv or a file)",
    )
    p.add_argument(
        "--proxy-port", type=int, default=2375, help="localhost port for the docker proxy"
    )
    p.add_argument(
        "--allow-exec",
        action="store_true",
        help="permit read-only commands INSIDE containers via docker exec "
        "(requires POST on the docker proxy — see SECURITY.md)",
    )
    p.add_argument(
        "--exec-container",
        action="append",
        default=[],
        metavar="NAME",
        help="container --allow-exec may reach (repeatable; required with --allow-exec)",
    )
    p.add_argument(
        "--exec-path",
        action="append",
        default=[],
        metavar="PREFIX",
        help="directory prefix cat/tail/head/grep may read inside a container, e.g. "
        "/app/storage/logs/ (repeatable; required with --allow-exec)",
    )
    p.add_argument(
        "--log-path",
        action="append",
        default=[],
        metavar="DIR",
        help="an application log directory on the host that tail/head/grep/zgrep may read "
        "in addition to /var/log, e.g. /opt/app/logs/ (repeatable; kept on re-enrolment)",
    )
    p.add_argument(
        "--log-source",
        action="append",
        default=[],
        metavar="NAME=SPEC",
        help="a named log source for read_logs: NAME=/dir/[:glob], NAME=docker:CONTAINER or "
        "NAME=journal:UNIT (repeatable; kept on re-enrolment)",
    )
    p.add_argument(
        "--no-discover",
        action="store_true",
        help="skip scanning the host for log files, services and containers",
    )
    p.add_argument(
        "--accept-detected",
        action="store_true",
        help="take every log source the scan finds, without the checklist",
    )
    p.set_defaults(func=cmd_enroll)

    p = sub.add_parser(
        "discover", help="find servers you can already reach with your existing SSH keys"
    )
    p.add_argument(
        "hosts", nargs="*", help="specific aliases to check (default: all in ~/.ssh/config)"
    )
    p.add_argument("--out", help="where to write hosts.yaml")
    p.add_argument("--force", action="store_true", help="overwrite an existing hosts.yaml")
    p.add_argument("--dry-run", action="store_true", help="print the config instead of writing it")
    p.add_argument("--no-probe", action="store_true", help="skip the live connection check")
    p.add_argument("--timeout", type=int, default=8)
    p.set_defaults(func=cmd_discover)

    p = sub.add_parser("rename", help="give a host a friendlier name (local only, no re-enrolment)")
    p.add_argument("old", nargs="?", help="current host name")
    p.add_argument("new", nargs="?", help="new host name")
    p.add_argument("--from", dest="from_file", metavar="FILE", help="apply names from a YAML file")
    p.add_argument("--interactive", action="store_true", help="walk every host")
    p.add_argument("--write-names", metavar="FILE", help="dump the current names for editing")
    p.set_defaults(func=cmd_rename)

    p = sub.add_parser("unenroll", help="remove everything enrolment installed on a host")
    p.add_argument("host", help="alias in hosts.yaml")
    p.add_argument(
        "--via", metavar="SSH_ALIAS", help="ssh_config alias with admin access to the host"
    )
    p.add_argument(
        "--admin-user",
        default=os.environ.get("USER", "root"),
        help="account with sudo, used as admin@hostname when no alias resolves to the host",
    )
    p.add_argument(
        "--plain-only",
        action="store_true",
        help="remove only the plain-mode key line and user-local shim from your account, "
        "keeping the hardened setup and the hosts.yaml entry",
    )
    p.add_argument("--remove-user", action="store_true", help="delete the diag account too")
    p.add_argument("--purge-log", action="store_true", help="delete the host audit log too")
    p.add_argument(
        "--local-only",
        action="store_true",
        help="drop the hosts.yaml entry without touching the host",
    )
    p.add_argument("--yes", action="store_true", help="proceed without confirmation")
    p.add_argument("--dry-run", action="store_true", help="print what would run")
    p.set_defaults(func=cmd_unenroll)

    p = sub.add_parser(
        "logs",
        help="a host's named log sources: list, scan for more, add, remove",
        description="safereach logs HOST [--check] | logs scan HOST | "
        "logs add HOST NAME=SPEC | logs remove HOST NAME",
    )
    p.add_argument("words", nargs="+", metavar="[ACTION] HOST [SPEC]")
    p.add_argument(
        "--check", action="store_true", help="read one line from each source through the shim"
    )
    p.add_argument(
        "--accept-detected", action="store_true", help="scan: take everything found, no checklist"
    )
    p.add_argument("--no-prompt", action="store_true", help="scan: take only pre-ticked items")
    p.add_argument(
        "--via", metavar="SSH_ALIAS", help="ssh_config alias with admin access to the host"
    )
    p.add_argument(
        "--admin-user",
        default=os.environ.get("USER", "root"),
        help="account with sudo, used as admin@hostname when no alias resolves to the host",
    )
    p.set_defaults(func=cmd_logs)

    p = sub.add_parser(
        "curl",
        help="which ports the agent may curl on a host: list, scan for more, add, remove",
        description="safereach curl HOST | curl scan HOST | curl add HOST PORT|HOST:PORT … | "
        "curl remove HOST PORT|HOST:PORT …",
    )
    p.add_argument("words", nargs="+", metavar="[ACTION] HOST [TARGET …]")
    p.add_argument("--no-prompt", action="store_true", help="scan: print the list, change nothing")
    p.add_argument(
        "--sudo-password-stdin",
        action="store_true",
        help="a hardened host whose sudo needs a password: read it from the first line of stdin",
    )
    p.add_argument(
        "--via", metavar="SSH_ALIAS", help="ssh_config alias with admin access to the host"
    )
    p.add_argument(
        "--admin-user",
        default=os.environ.get("USER", "root"),
        help="account with sudo, used as admin@hostname when no alias resolves to the host",
    )
    p.set_defaults(func=cmd_curl)

    p = sub.add_parser(
        "tools",
        help="which commands the agent may run on a host: list, add, remove",
        description="safereach tools HOST | tools add HOST TOOL … | tools remove HOST TOOL … | "
        "tools add --all TOOL …\n\n`defaults` as a TOOL means everything a new host gets.",
    )
    p.add_argument("words", nargs="*", metavar="[ACTION] HOST [TOOL …]")
    p.add_argument(
        "--all",
        nargs="*",
        metavar="TOOL",
        help="every host in hosts.yaml; give no HOST",
    )
    p.add_argument(
        "--sudo-password-stdin",
        action="store_true",
        help="a hardened host whose sudo needs a password: read it from the first line of stdin",
    )
    p.add_argument(
        "--via", metavar="SSH_ALIAS", help="ssh_config alias with admin access to the host"
    )
    p.add_argument(
        "--admin-user",
        default=os.environ.get("USER", "root"),
        help="account with sudo, used as admin@hostname when no alias resolves to the host",
    )
    p.set_defaults(func=cmd_tools)

    p = sub.add_parser("validate", help="check a command against the allowlist, offline")
    p.add_argument("command")
    p.add_argument("--host", help="apply this host's allow list and curl targets")
    p.add_argument("--curl-targets", nargs="*", default=None)
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("hosts", help="list configured hosts with their addresses")
    p.add_argument("--json", action="store_true", help="machine-readable list on stdout")
    p.set_defaults(func=cmd_hosts)

    p = sub.add_parser("doctor", help="verify config, keys, connectivity and shim versions")
    p.add_argument("--offline", action="store_true", help="skip network checks")
    p.add_argument(
        "--processes",
        action="store_true",
        help="also list running safereach servers and flag ones older than this version",
    )
    p.add_argument("--fix", action="store_true", help="re-push the shim to any drifted host")
    p.add_argument(
        "--force",
        action="store_true",
        help="--fix: also replace a shim NEWER than this version (a downgrade)",
    )
    p.add_argument(
        "--sudo-password-stdin",
        action="store_true",
        help="a root-owned (hardened) shim on a host whose sudo needs a password: read it "
        "from the first line of stdin instead of prompting",
    )
    p.add_argument(
        "--via", metavar="SSH_ALIAS", help="--fix: ssh_config alias with admin access to the host"
    )
    p.add_argument(
        "--admin-user",
        default=os.environ.get("USER", "root"),
        help="--fix: account used as admin@hostname when no alias resolves to the host",
    )
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser(
        "provision", help="set up a remote host (user, groups, shim, authorized_keys)"
    )
    p.add_argument("host")
    p.add_argument(
        "--admin-user",
        default=os.environ.get("USER", "root"),
        help="the account with sudo on the target (NOT the diag user)",
    )
    p.add_argument(
        "--diag-user",
        default=None,
        help="the unprivileged account to create (default: diag; never your own account)",
    )
    p.add_argument(
        "--sudo-password-stdin",
        action="store_true",
        help="read the admin account's sudo password from stdin (ssh-config hosts)",
    )
    p.add_argument("--yes", action="store_true", help="proceed without confirmation")
    p.add_argument("--dry-run", action="store_true", help="print what would run")
    p.set_defaults(func=cmd_provision)

    p = sub.add_parser("shim-update", help="rebuild and redeploy the shim")
    p.add_argument("host", nargs="?")
    p.add_argument("--all", action="store_true")
    p.add_argument(
        "--force",
        action="store_true",
        help="replace a shim this version does not know (most likely newer) anyway",
    )
    p.add_argument(
        "--sudo-password-stdin",
        action="store_true",
        help="a root-owned (hardened) shim on a host whose sudo needs a password: read it "
        "from the first line of stdin instead of prompting",
    )
    p.add_argument(
        "--via", metavar="SSH_ALIAS", help="ssh_config alias with admin access to the host"
    )
    p.add_argument(
        "--admin-user",
        default=os.environ.get("USER", "root"),
        help="account used as admin@hostname when no alias resolves to the host",
    )
    p.set_defaults(func=cmd_shim_update)

    p = sub.add_parser("shim-build", help="write the shim to a file without deploying it")
    p.add_argument("--out", default="./safereach-shim", help="destination path")
    p.add_argument(
        "--print-version", action="store_true", help="print the fingerprint only, build nothing"
    )
    p.set_defaults(func=cmd_shim_build)

    _describe_subcommands(sub)
    return parser


def _is_server_invocation(args: list[str]) -> bool:
    """True when the arguments are only ones the stdio server understands.

    No arguments at all is the common case — that is how an agent launches it.
    """
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--config" and i + 1 < len(args):
            i += 2
            continue
        if arg.startswith("--config="):
            i += 1
            continue
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    args_list = sys.argv[1:] if argv is None else argv

    # argparse would print its own plain-text help here.
    if args_list and args_list[0] in {"-h", "--help"}:
        print_rich_help()
        return 0

    # Server mode is the no-subcommand default, and it has to be decided before argparse
    # so that a bare `safereach --config X` is not answered with a usage message on
    # stdout — which would corrupt the JSON-RPC stream.
    #
    # The test is "does this invocation consist only of server arguments", not "is a
    # subcommand absent". Anything else — including `--help` and `--version` — belongs to
    # argparse. Getting this backwards meant `--help` started the server and died looking
    # for hosts.yaml.
    if _is_server_invocation(args_list):
        if not args_list and sys.stdin.isatty():
            print_rich_help()
            return 0
        if False:
            # A human typed `safereach` and would otherwise watch a silent server wait
            # on stdin forever. Agents launch it over a pipe, never a TTY.
            return 0

        from .server import run

        run()
        return 0

    parser = build_parser()
    args = parser.parse_args(args_list)
    if not getattr(args, "func", None):
        parser.print_help(sys.stderr)
        return 2
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        say(f"{BAD} {exc}")
        return 1
    finally:
        console.settle()


if __name__ == "__main__":
    raise SystemExit(main())
