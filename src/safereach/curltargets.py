"""Which ``host:port`` pairs an agent may curl on a host: find candidates, edit the list.

A fresh enrolment permits ``localhost`` and ``127.0.0.1``, which cover ports 80 and 443
only. That is deliberate (a bare name once meant every port, Docker API included), but it
left every health check on an app port refused: in one operator's audit log, 29 of 32
curl calls. ``safereach curl scan`` lists what is listening so the operator can pick the
app ports, the way ``logs scan`` does for logs.

Nothing here probes a port. Sending HTTP to an unknown listener is a write to someone
else's service (Redis logs it as an attack), so the operator decides from the process and
container names. Nothing is pre-selected, for the same reason.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .validator import Rejected, _target_matches

__all__ = [
    "NOT_HTTP",
    "Listener",
    "build_listeners",
    "choose",
    "denied_target",
    "parse_target",
    "render_list",
    "yaml_line",
]

#: Well-known ports that are not an app's HTTP endpoint, or are an admin API no agent
#: should read. Left out of the checklist; `curl add` still accepts one by name.
NOT_HTTP: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    111: "rpcbind",
    139: "SMB",
    445: "SMB",
    465: "SMTP",
    587: "SMTP",
    631: "CUPS",
    993: "IMAP",
    1433: "SQL Server",
    2019: "Caddy admin API",
    2375: "Docker API",
    2376: "Docker API",
    2379: "etcd",
    2380: "etcd",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5672: "RabbitMQ",
    6379: "Redis",
    6443: "Kubernetes API",
    8500: "Consul API",
    9042: "Cassandra",
    9092: "Kafka",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    10250: "kubelet API",
    11211: "memcached",
    27017: "MongoDB",
}

_WILDCARDS = frozenset({"0.0.0.0", "*", "::", ""})
_NAME = r"[a-z0-9](?:[a-z0-9.\-]{0,251}[a-z0-9])?"
_TARGET_RE = re.compile(rf"(?:({_NAME})|\[([0-9a-f:]{{2,45}})\])(?::([0-9]{{1,5}}))?")


def parse_target(raw: str) -> list[str]:
    """The ``curl_targets`` entries one argument means.

    A bare port is shorthand for that port on this host, under both names agents use.
    """
    text = raw.strip().lower()
    if text.isdigit():
        _check_port(int(text), raw)
        return [f"localhost:{int(text)}", f"127.0.0.1:{int(text)}"]
    match = _TARGET_RE.fullmatch(text)
    if not match:
        raise Rejected(
            f"{raw!r} is not a curl target",
            "give a port (3080), or host:port (localhost:3080); no scheme and no path",
        )
    if match.group(3):
        _check_port(int(match.group(3)), raw)
    return [text]


def _check_port(port: int, raw: str) -> None:
    if not 1 <= port <= 65535:
        raise Rejected(f"{raw!r}: port must be between 1 and 65535")


def denied_target(target: str, denied: list[str]) -> bool:
    """Whether ``target`` is the host's Docker proxy, which the shim refuses regardless."""
    host, _, port = target.rpartition(":")
    return bool(host and port.isdigit()) and any(
        _target_matches(host.strip("[]"), int(port), entry) for entry in denied
    )


@dataclass
class Listener:
    port: int
    targets: list[str]
    label: str
    permitted: bool = False
    selected: bool = False


def build_listeners(
    facts: dict[str, Any], current: list[str], denied: list[str]
) -> tuple[list[Listener], list[str]]:
    """Scan facts → ``(candidates, left out)``, one candidate per port, sorted by port."""
    addrs: dict[int, set[str]] = {}
    names: dict[int, set[str]] = {}
    for entry in facts.get("listeners") or []:
        port = int(entry["port"])
        addrs.setdefault(port, set()).add(str(entry["addr"]).strip("[]").lower())
        if entry.get("process"):
            names.setdefault(port, set()).add(_clean(entry["process"]))
    for entry in facts.get("containers") or []:
        names.setdefault(int(entry["port"]), set()).add(f"container {_clean(entry['name'])}")

    found: list[Listener] = []
    skipped: list[str] = []
    for port in sorted(addrs):
        label = ", ".join(sorted(n for n in names.get(port, ()) if n != "docker-proxy"))
        targets = _targets_for(port, addrs[port])
        if port in NOT_HTTP:
            skipped.append(f"{port} ({NOT_HTTP[port]})")
            continue
        if any(denied_target(t, denied) for t in targets):
            skipped.append(f"{port} (Docker API)")
            continue
        permitted = all(_covered(t, current) for t in targets)
        found.append(Listener(port, targets, label or "unknown process", permitted))
    return found, skipped


def _clean(name: object) -> str:
    """A name from the host, safe to print: it is chosen by whoever runs the process."""
    return re.sub(r"[^A-Za-z0-9_.:@/\-]", "?", str(name))[:60]


def _targets_for(port: int, addrs: set[str]) -> list[str]:
    if any(a in _WILDCARDS or a.startswith("127.") or a == "::1" for a in addrs):
        return [f"localhost:{port}", f"127.0.0.1:{port}"]
    return [f"[{a}]:{port}" if ":" in a else f"{a}:{port}" for a in sorted(addrs)]


def _covered(target: str, current: list[str]) -> bool:
    host, _, port = target.rpartition(":")
    return any(_target_matches(host.strip("[]"), int(port), entry) for entry in current)


def render_list(alias: str, items: list[Listener], skipped: list[str]) -> str:
    lines = [f"Listening on {alias}:"]
    for n, item in enumerate(items, 1):
        mark = "ok" if item.permitted else "x" if item.selected else " "
        note = " (already permitted)" if item.permitted else ""
        lines.append(f"  {n:>2}. ({mark:^2}) {item.port:<6} {item.label}{note}")
    if not items:
        lines.append("  nothing that looks like an HTTP service")
    if skipped:
        lines.append(f"  left out: {', '.join(skipped)}")
    return "\n".join(lines)


def choose(
    alias: str,
    items: list[Listener],
    skipped: list[str],
    ask: Callable[[str], str],
    show: Callable[[str], None],
) -> list[str]:
    """Let the operator pick ports; return the targets to add. Enter alone adds nothing."""
    while True:
        show(render_list(alias, items, skipped))
        answer = ask("Numbers to toggle (e.g. 1 3), Enter to save what is ticked\n> ").strip()
        if not answer:
            return [t for item in items if item.selected for t in item.targets]
        # As in the log checklist: understand the whole line before acting on any of it.
        tokens = answer.replace(",", " ").split()
        bad = [t for t in tokens if not (t.isdecimal() and 1 <= int(t) <= len(items))]
        if bad:
            show(f"  not understood: {' '.join(repr(t) for t in bad[:6])}; nothing changed")
            continue
        for token in tokens:
            item = items[int(token) - 1]
            if not item.permitted:
                item.selected = not item.selected


def yaml_line(targets: list[str]) -> str:
    """The ``curl_targets:`` line. Quoted: ``[::1]:80`` is not a plain YAML scalar."""
    return "    curl_targets: [" + ", ".join(f'"{t}"' for t in targets) + "]"
