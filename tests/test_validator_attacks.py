"""The adversarial corpus.

Every command here must be refused. A regression in this file means the agent gained a
capability it should not have, so each case is asserted individually rather than in a
loop with one aggregate assertion — the failure output should name the exact bypass.
"""

from __future__ import annotations

import shlex

import pytest
from conftest import ATTACKS

from safereach.validator import Rejected, render, validate


@pytest.mark.parametrize(
    ("category", "command"),
    ATTACKS,
    ids=[f"{cat}:{cmd[:48]}" for cat, cmd in ATTACKS],
)
def test_attack_is_rejected(category: str, command: str, spec: dict, ctx: dict) -> None:
    try:
        result = validate(command, spec, ctx=ctx)
    except Rejected:
        return
    pytest.fail(
        f"{category}: {command!r} was ACCEPTED and would have run as {render(result.argv)!r}"
    )


def test_rejections_explain_themselves(spec: dict, ctx: dict) -> None:
    """A denial the agent cannot act on makes it flail instead of self-correcting."""
    with pytest.raises(Rejected) as excinfo:
        validate("journalctl -u nginx | grep error", spec, ctx=ctx)
    rendered = excinfo.value.render()
    assert "metacharacter" in rendered
    assert "--grep" in rendered, "should point at the server-side filtering alternative"


def test_denied_flag_names_the_reason(spec: dict, ctx: dict) -> None:
    with pytest.raises(Rejected) as excinfo:
        validate("curl --unix-socket /var/run/docker.sock http://localhost/", spec, ctx=ctx)
    assert "Docker API" in excinfo.value.reason


def test_denied_subcommand_names_the_reason(spec: dict, ctx: dict) -> None:
    with pytest.raises(Rejected) as excinfo:
        validate("docker exec app id", spec, ctx=ctx)
    assert "code execution" in excinfo.value.reason


def test_host_allowlist_narrows_but_never_widens(spec: dict, ctx: dict) -> None:
    """A host's `allow` list can only ever restrict the global spec."""
    validate("df -h", spec, allow=["df"], ctx=ctx)

    with pytest.raises(Rejected, match="not permitted on this host"):
        validate("journalctl -n 5", spec, allow=["df"], ctx=ctx)

    # Naming a binary that is not in the global spec does not conjure it into existence.
    with pytest.raises(Rejected, match="not an allowlisted command"):
        validate("nmap localhost", spec, allow=["nmap", "df"], ctx=ctx)


def test_curl_targets_default_deny(spec: dict) -> None:
    """An empty curl_targets means curl reaches nothing, not everything."""
    with pytest.raises(Rejected, match="no permitted curl targets"):
        validate("curl http://localhost/", spec, ctx={"curl_targets": []})


def test_traversal_rejected_before_prefix_match(spec: dict, ctx: dict) -> None:
    """`/var/log/../../etc/shadow` satisfies the prefix but must still be refused."""
    with pytest.raises(Rejected, match=r"\.\."):
        validate("tail -n 5 /var/log/../../etc/shadow", spec, ctx=ctx)


def test_flag_value_cannot_swallow_the_next_flag(spec: dict, ctx: dict) -> None:
    with pytest.raises(Rejected, match="expects a value"):
        validate("journalctl -u -n 5", spec, ctx=ctx)


def test_oversized_input_rejected(spec: dict, ctx: dict) -> None:
    with pytest.raises(Rejected, match="too long"):
        validate("df -h " + "x" * 5000, spec, ctx=ctx)


def test_int_bounds_enforced(spec: dict, ctx: dict) -> None:
    validate("journalctl -n 2000", spec, ctx=ctx)
    with pytest.raises(Rejected, match="at most 2000"):
        validate("journalctl -n 2001", spec, ctx=ctx)


@pytest.mark.parametrize("command", [c for _, c in ATTACKS if c.strip()])
def test_no_attack_ever_produces_executable_output(command: str, spec: dict, ctx: dict) -> None:
    """Belt and braces: even if something were accepted, it must not gain shell meaning.

    This is the property that makes the design robust to a validator bug. Accepted argv
    is re-quoted with `shlex.quote` before being sent, so a token containing `;` becomes a
    literal argument rather than a command separator.
    """
    try:
        result = validate(command, spec, ctx=ctx)
    except Rejected:
        return
    assert shlex.split(render(result.argv)) == result.argv


# --- 0.5.4: `@` in paths and the empty grep pattern open nothing else ------------------

AT_AND_EMPTY_ATTACKS = [
    # `@` widens the file-name alphabet only: traversal and prefixes hold.
    "stat /opt/@../../etc/shadow",
    "ls /opt/node_modules/@x/../../../etc",
    "tail -n 5 /var/log/@/../../etc/shadow",
    "grep x /var/log/@x/../../../etc/shadow",
    "zgrep x /var/log/@x/../../../etc/shadow.gz",
    "du -sh /home/@deploy",
    "ls /etc/@x",
    "stat /root/@x",
    # a path must still start with '/', so `@file` cannot appear as one
    "ls @/etc/passwd",
    "stat @/etc/shadow",
    "grep x @/etc/shadow",
    "tail -n 5 @/var/log/syslog",
    # the protected-path list still sees through an `@` file name
    "ls /etc/safereach/@x",
    "stat /proc/1/@x",
    # grep and zgrep read logs, not application code, with or without a pattern
    'grep "" /opt/synapse/node_modules/@librechat/agents/dist/index.js',
    'grep -c "" /opt/synapse/.env',
    'grep -r "" /opt/',
    'zgrep "" /etc/shadow.gz',
    'grep "" /etc/shadow',
    # an empty FILE argument is not a pattern
    'grep x ""',
    'zgrep x ""',
    # `-f` (pattern list from a file) stays denied whatever the pattern is
    'grep -f /etc/shadow "" /var/log/syslog',
]


@pytest.mark.parametrize("command", AT_AND_EMPTY_ATTACKS)
def test_at_and_empty_pattern_attacks_rejected(command: str, spec: dict, ctx: dict) -> None:
    try:
        result = validate(command, spec, ctx=ctx)
    except Rejected:
        return
    pytest.fail(f"{command!r} was ACCEPTED and would have run as {render(result.argv)!r}")


@pytest.mark.parametrize(
    "command",
    [
        # positional (the URL slot) and a flag value: curl reads `@file` as file contents
        "curl @/etc/passwd",
        "curl -H 'X-A: b' @/etc/passwd",
    ],
)
def test_curl_still_refuses_values_starting_with_at(command: str, spec: dict, ctx: dict) -> None:
    """`@` in paths is for file names; curl's `@file` (read a local file) stays refused."""
    with pytest.raises(Rejected, match="'@'"):
        validate(command, spec, ctx=ctx)


def test_curl_header_value_cannot_carry_at(spec: dict, ctx: dict) -> None:
    with pytest.raises(Rejected):
        validate("curl -H 'X-A: @/etc/passwd' http://localhost/", spec, ctx=ctx)


# --- 0.5.5: `docker ps --format` and the rewritten spellings open nothing else ---------

FORMAT_AND_REWRITE_ATTACKS = [
    # labels hold basic-auth hashes and tokens; commands hold passwords; mounts, host paths
    "docker ps --format '{{.Labels}}'",
    """docker ps --format '{{.Label "traefik.http.middlewares.a.basicauth.users"}}'""",
    "docker ps --format '{{.Command}}'",
    "docker ps --format '{{.Mounts}}'",
    # no way to a whole object, a function, a pipeline, a variable or a block
    "docker ps --format '{{.}}'",
    "docker ps --format '{{json .}}'",
    # docker's own named formats: both print every label
    "docker ps --format json",
    "docker ps --format raw",
    "docker container ls --format json",
    "docker ps --format=json",
    "docker ps --format '{{.Names | json}}'",
    "docker ps --format '{{.Names.Labels}}'",
    "docker ps --format '{{range .Labels}}{{.}}{{end}}'",
    "docker ps --format '{{$x := .Labels}}{{$x}}'",
    "docker ps --format '{{- .Labels -}}'",
    "docker ps --format '{{.Names}}{{.Labels}}'",
    "docker ps --format '{{{.Names}}'",
    "docker ps --format '{{/* x */}}{{.Labels}}'",
    "docker ps --no-trunc",
    # `inspect` stays without --format everywhere
    "docker inspect --format '{{.Names}}' app",
    "docker container inspect --format '{{.Names}}' app",
    # -f is follow on one subcommand and filter on another, so it is never rewritten
    "docker logs -f app",
    "docker logs -tf app",
    "docker compose logs -f",
    "docker -a ps",
    "docker -H tcp://evil:2375 ps",
    # a rewrite meets the same limits as the form it stands for
    "docker logs -n 999999 app",
    "head -999999 /var/log/syslog",
    "head -60 /etc/shadow",
    "tail -5 -n 5 /var/log/syslog",
    "tail -5f /var/log/syslog",
    "ls -d /root",
    "docker ps -a --all",
    # a cluster ending in a value flag still checks every letter and the value
    "ps -eo pid,args",
    "ps -efo pid",
    "ps -oe pid",
    "grep -rf /etc/shadow /var/log/syslog",
    "grep -im 999999 x /var/log/syslog",
    "ps -e --sort '-rss;id'",
]


@pytest.mark.parametrize("command", FORMAT_AND_REWRITE_ATTACKS)
def test_format_and_rewrite_attacks_rejected(command: str, spec: dict, ctx: dict) -> None:
    try:
        result = validate(command, spec, ctx=ctx)
    except Rejected:
        return
    pytest.fail(f"{command!r} was ACCEPTED and would have run as {render(result.argv)!r}")


def test_format_refusal_names_the_permitted_fields(spec: dict, ctx: dict) -> None:
    with pytest.raises(Rejected) as exc:
        validate("docker ps --format '{{.Labels}}'", spec, ctx=ctx)
    assert "{{.Names}}" in exc.value.render()


def test_format_pattern_fails_fast(spec: dict, ctx: dict) -> None:
    """A near miss at full length must not backtrack for seconds, on either side."""
    import time

    started = time.perf_counter()
    with pytest.raises(Rejected):
        validate("docker ps --format '" + "{{.Names}} " * 40 + "{{'", spec, ctx=ctx)
    assert time.perf_counter() - started < 0.5


def test_every_rewrite_lands_on_a_permitted_flag(spec: dict) -> None:
    """A rewrite is a spelling, never a permission: target permitted, source not denied."""
    for binary, bspec in spec.items():
        for group in [bspec, *(p for p in bspec.get("subcommand_paths") or [])]:
            if not isinstance(group, dict):
                continue
            for source, target in (group.get("rewrites") or {}).items():
                assert target in group["flags"], f"{binary}: {source} -> {target}"
                assert source not in (bspec.get("deny_flags") or {}), f"{binary}: {source}"
                assert source != "-f", f"{binary}: -f is ambiguous and must stay refused"
            if group.get("numeric_shorthand"):
                assert group["numeric_shorthand"] in group["flags"]
