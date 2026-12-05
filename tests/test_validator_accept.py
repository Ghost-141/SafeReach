"""Acceptance cases and the round-trip invariant.

A validator that rejects everything is trivially safe and useless, so these pin the legal
forms to their exact argv — including the force-injected flags, which is where the two
subtlest bugs lived (a stray value left behind by `--tail`, and alias-blind dedup adding a
second `--silent` when `-s` was already present).
"""

from __future__ import annotations

import json
import shlex

import pytest
from conftest import ACCEPTS

from safereach.validator import Rejected, render, spec_summary, validate


@pytest.mark.parametrize(("command", "expected"), ACCEPTS, ids=[c[:48] for c, _ in ACCEPTS])
def test_accepted_with_exact_argv(command: str, expected: list[str], spec: dict, ctx: dict) -> None:
    result = validate(command, spec, ctx=ctx)
    assert result.argv == expected


@pytest.mark.parametrize("command", [c for c, _ in ACCEPTS], ids=[c[:48] for c, _ in ACCEPTS])
def test_round_trip_invariant(command: str, spec: dict, ctx: dict) -> None:
    """`shlex.split(render(argv)) == argv` for everything we accept.

    This is the structural guarantee that the remote shell cannot observe a token
    boundary we did not intend, and it is what lets quoting rather than blocklisting be
    the primary defence against metacharacters.
    """
    result = validate(command, spec, ctx=ctx)
    assert shlex.split(render(result.argv)) == result.argv


def test_force_injection_is_idempotent(spec: dict, ctx: dict) -> None:
    """Running an already-normalised command must not accumulate flags."""
    once = validate("docker stats", spec, ctx=ctx)
    twice = validate(render(once.argv), spec, ctx=ctx)
    assert once.argv == twice.argv


@pytest.mark.parametrize("command", [c for c, _ in ACCEPTS])
def test_all_accepts_are_idempotent(command: str, spec: dict, ctx: dict) -> None:
    first = validate(command, spec, ctx=ctx)
    second = validate(render(first.argv), spec, ctx=ctx)
    assert first.argv == second.argv, "re-validating a rendered command changed it"


def test_alias_dedup_in_force_injection(spec: dict, ctx: dict) -> None:
    """`-s` and `--silent` are the same flag; forcing must notice that."""
    result = validate("curl -s http://localhost/", spec, ctx=ctx)
    assert result.argv.count("-s") == 1
    assert "--silent" not in result.argv


def test_forced_value_flag_not_orphaned(spec: dict, ctx: dict) -> None:
    """`--tail 500` must be injected as a pair, or not at all — never a bare `500`."""
    result = validate("docker logs --tail 200 app", spec, ctx=ctx)
    assert "500" not in result.argv
    assert result.argv == ["docker", "logs", "--tail", "200", "app"]


def test_long_and_short_forms_equivalent(spec: dict, ctx: dict) -> None:
    short = validate("journalctl -u nginx -n 5", spec, ctx=ctx)
    long = validate("journalctl --unit nginx --lines 5", spec, ctx=ctx)
    assert short.argv[1:3] == ["-u", "nginx"]
    assert long.argv[1:3] == ["--unit", "nginx"]
    assert len(short.argv) == len(long.argv)


def test_inline_and_separated_values_both_work(spec: dict, ctx: dict) -> None:
    for form in ("journalctl -n 5", "journalctl -n5", "journalctl --lines=5"):
        result = validate(form, spec, ctx=ctx)
        assert "5" in result.argv


def test_repeatable_flag_allowed_twice(spec: dict, ctx: dict) -> None:
    result = validate("journalctl -u nginx -u redis", spec, ctx=ctx)
    assert result.argv.count("-u") == 2


def test_non_repeatable_flag_refused_twice(spec: dict, ctx: dict) -> None:
    with pytest.raises(Rejected, match="more than once"):
        validate("journalctl -n 5 -n 10", spec, ctx=ctx)


def test_docker_subcommand_paths_resolve_longest_first(spec: dict, ctx: dict) -> None:
    nested = validate("docker container ls", spec, ctx=ctx)
    assert nested.subcommand == ("container", "ls")
    flat = validate("docker ps", spec, ctx=ctx)
    assert flat.subcommand == ("ps",)


def test_spec_summary_is_actionable(spec: dict) -> None:
    """`describe_commands` output is what stops the agent guessing."""
    summary = spec_summary(spec)
    assert "journalctl" in summary
    assert "-u" in summary["journalctl"]["flags"]
    assert "status" in summary["systemctl"]["subcommands"]
    assert "exec" in summary["docker"]["never_permitted"]
    assert summary["docker"]["note"].startswith("long flags only")
    assert summary["tail"]["paths_limited_to"] == ["/var/log/"]

    narrowed = spec_summary(spec, allow=["df"])
    assert set(narrowed) == {"df"}


# --- 0.5.4: `@` in file paths, and an empty grep pattern ------------------------------
#
# Seen in the audit log: agents refused `stat`/`ls` on npm scoped packages under
# /opt/<app>/node_modules/@scope/…, and `grep -c "" FILE` (a line count) refused because
# the pattern had to be one character or more.

SCOPED = "/opt/synapse/node_modules/@librechat/agents"
#: A host that registered an application log directory holding an `@`.
AT_LOG_DIR = "/opt/app/@scope/logs/"


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        (f"ls -la {SCOPED}", ["ls", "-l", "-a", SCOPED]),
        (f"stat {SCOPED}/package.json", ["stat", f"{SCOPED}/package.json"]),
        (
            f"stat -c '%s %y' {SCOPED}/dist/index.js",
            ["stat", "-c", "%s %y", f"{SCOPED}/dist/index.js"],
        ),
        (f"du -sh {SCOPED}", ["du", "-s", "-h", SCOPED]),
        (f"df -h {SCOPED}", ["df", "-h", SCOPED]),
        ("tail -n 50 /var/log/app@2/out.log", ["tail", "-n", "50", "/var/log/app@2/out.log"]),
        ("head -n 5 /var/log/user@1000.log", ["head", "-n", "5", "/var/log/user@1000.log"]),
        (
            "grep -c error /var/log/app@2/out.log",
            ["grep", "-c", "error", "/var/log/app@2/out.log"],
        ),
        (
            "zgrep -c error /var/log/app@2/out.log.1.gz",
            ["zgrep", "-c", "error", "/var/log/app@2/out.log.1.gz"],
        ),
        # an `@` anywhere after the leading slash, including at the start of a segment
        ("ls /var/log/@x", ["ls", "/var/log/@x"]),
    ],
)
def test_at_sign_in_paths(command: str, expected: list[str], spec: dict, ctx: dict) -> None:
    result = validate(command, spec, ctx=ctx)
    assert result.argv == expected
    assert validate(render(result.argv), spec, ctx=ctx).argv == expected


def test_at_sign_in_a_registered_log_directory(spec: dict, ctx: dict) -> None:
    """extra_path_prefixes_from still applies to paths with `@` in them."""
    host_ctx = {**ctx, "log_path_prefixes": [AT_LOG_DIR]}
    for cmd in ("tail", "grep x", "zgrep x"):
        path = AT_LOG_DIR + ("app.log.gz" if cmd.startswith("zgrep") else "app.log")
        assert validate(f"{cmd} {path}", spec, ctx=host_ctx).argv[-1] == path


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ('grep -c "" /var/log/syslog', ["grep", "-c", "", "/var/log/syslog"]),
        ("grep -c '' /var/log/syslog", ["grep", "-c", "", "/var/log/syslog"]),
        (
            'grep -c "" /var/log/syslog /var/log/auth.log',
            ["grep", "-c", "", "/var/log/syslog", "/var/log/auth.log"],
        ),
        ('zgrep -c "" /var/log/syslog.2.gz', ["zgrep", "-c", "", "/var/log/syslog.2.gz"]),
    ],
)
def test_empty_grep_pattern_counts_lines(
    command: str, expected: list[str], spec: dict, ctx: dict
) -> None:
    result = validate(command, spec, ctx=ctx)
    assert result.argv == expected
    # The empty element survives the client's rendering (plain hosts) and the shim's
    # JSON wire format (`@run [...]`) as one argv element, not as nothing.
    assert render(result.argv) == command.replace('""', "''")
    assert validate(render(result.argv), spec, ctx=ctx).argv == expected
    assert json.loads(json.dumps(result.argv)) == expected


def test_empty_pattern_is_only_the_pattern(spec: dict, ctx: dict) -> None:
    """Only the first positional may be empty; an empty FILE argument is still refused."""
    with pytest.raises(Rejected):
        validate('grep -c x ""', spec, ctx=ctx)
    with pytest.raises(Rejected):
        validate('zgrep -c x ""', spec, ctx=ctx)
    with pytest.raises(Rejected):
        validate('tail -n 5 ""', spec, ctx=ctx)
