"""A host whose own policy disagrees with hosts.yaml (found live on 0.5.2).

synapse-sandbox was enrolled plain, but a leftover /etc/safereach/config.json from an
earlier hardened attempt sat on it. The shim reads that file first, so every one of the
28 log sources hosts.yaml listed was "not a log source on this host" — while `doctor`
said ok and `logs --check` printed "ok" for containers that no longer exist.
"""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from safereach import cli
from safereach.config import HostConfig
from safereach.server import log_refusal_message

BAD, OK, WARN = cli.BAD, cli.OK, cli.WARN

SHADOWED = "Rejected: 'api' is not a log source on this host\nAvailable: (none configured)"


# --- logs --check rows -------------------------------------------------------------------


def test_a_missing_container_is_a_failure_not_ok() -> None:
    marker, _, detail = cli._source_row(
        "kb-rag", 1, "Error response from daemon: No such container: kb-rag\n", ""
    )
    assert marker == BAD and "No such container" in detail


def test_a_shim_refusal_is_a_failure() -> None:
    marker, _, detail = cli._source_row("api", 92, "", SHADOWED)
    assert marker == BAD and cli.NOT_A_SOURCE in detail


def test_readable_and_empty_sources_keep_their_rows() -> None:
    assert cli._source_row("a", 0, "line one\nline two\n", "")[0] == OK
    assert cli._source_row("a", 0, "", "")[0] == WARN


def test_every_source_unknown_points_at_the_shadowing_root_policy() -> None:
    hint = cli.policy_drift_hint("sb", 28, 28)
    assert "28 of 28" in hint
    assert "/etc/safereach/config.json" in hint and "--hardened" in hint
    assert "sudo rm /etc/safereach/config.json" in hint


def test_some_sources_unknown_points_at_logs_add() -> None:
    hint = cli.policy_drift_hint("sb", 2, 5)
    assert "logs add sb" in hint and "/etc/safereach" not in hint


# --- plain enrol refuses when a root policy would shadow it ---------------------------------


def test_plain_enrol_refuses_over_a_root_policy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    key = tmp_path / "id"
    Path(str(key) + ".pub").write_text("ssh-ed25519 AAAA test\n")
    monkeypatch.setattr(cli, "KEY_PATH", key)
    calls: list[list[str]] = []

    def fake_run(argv, **kw):  # noqa: ANN001, ANN003
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "/home/bdren\nROOT_POLICY\n", "")

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    assert cli._enroll_one("sb", tmp_path / "shim", "x", None) is None
    assert len(calls) == 1, "nothing may be uploaded or installed after the probe"
    assert cli.HOME_PROBE in calls[0]
    err = capsys.readouterr()
    text = " ".join((err.out + err.err).split())  # rich wraps at 80 columns
    assert "reads it before the policy a plain enrolment writes" in text
    assert "enroll sb --hardened" in text


def test_home_probe_reports_a_root_policy_only_when_present(tmp_path: Path) -> None:
    out = subprocess.run(
        ["bash", "-c", cli.HOME_PROBE], capture_output=True, text=True, check=True
    ).stdout.splitlines()
    assert out[0].startswith("/")
    assert (cli.ROOT_POLICY_MARK in out) == Path("/etc/safereach/config.json").exists()


# --- doctor ------------------------------------------------------------------------------


class _Pool:
    def __init__(self, stderr: str) -> None:
        self.stderr = stderr
        self.wires: list[str] = []

    async def run(self, host, wire, log_output=False):  # noqa: ANN001
        self.wires.append(wire)
        return SimpleNamespace(exit_code=92, stdout="", stderr=self.stderr)


def _host(**kw) -> HostConfig:  # noqa: ANN003
    return HostConfig(alias="sb", ssh_config_host="sb", **kw)


def test_doctor_names_a_source_the_host_does_not_know() -> None:
    host = _host(log_sources={"api": {"kind": "docker", "container": "api"}})
    pool = _Pool(SHADOWED)
    assert asyncio.run(cli._unknown_source(pool, host)) == "api"
    assert pool.wires and '"lines": 1' in pool.wires[0]


def test_doctor_is_quiet_when_the_host_knows_it_or_has_none() -> None:
    host = _host(log_sources={"api": {"kind": "docker", "container": "api"}})
    assert asyncio.run(cli._unknown_source(_Pool("some other error"), host)) is None
    pool = _Pool(SHADOWED)
    assert asyncio.run(cli._unknown_source(pool, _host())) is None
    assert pool.wires == [], "no sources, no extra read"


# --- the agent's read_logs refusal ---------------------------------------------------------


def test_read_logs_refusal_tells_the_agent_the_lists_disagree() -> None:
    msg = log_refusal_message("sb", "api", SHADOWED)
    assert msg.startswith("Rejected: 'api' is not a log source")
    assert "safereach doctor" in msg and "out of step" in msg


def test_other_refusals_pass_through_unchanged() -> None:
    assert log_refusal_message("sb", "api", "Rejected: grep too long\n") == (
        "Rejected: grep too long"
    )
    assert log_refusal_message("sb", "api", "") == "refused by the host"
