"""Fingerprint direction (0.5.3 item 5) and the release's "fingerprint unchanged" rule.

Seen live: agents still on 0.5.0 told the operator to `shim-update` hosts that 0.5.2 had
already updated. Following that advice would have put the old shim back.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from safereach import __version__, cli
from safereach.config import HostConfig, Settings, load_command_spec
from safereach.fingerprints import KNOWN_FINGERPRINTS, classify, describe
from safereach.server import shim_mismatch_message
from safereach.versioning import fingerprint

CURRENT = fingerprint(load_command_spec())
OLDER = KNOWN_FINGERPRINTS["0.5.0"]
NEWER = "ffffffffffff"


def test_this_release_is_listed_with_its_fingerprint() -> None:
    """The release check: a version whose fingerprint is not listed cannot ship."""
    assert KNOWN_FINGERPRINTS.get(__version__) == CURRENT, (
        f"add {__version__!r}: {CURRENT!r} to safereach/fingerprints.py"
    )


def test_fingerprint_pinned_for_0_6_0() -> None:
    """0.6.0 widens the allowlist (GPU, disk and CPU tools, kubectl rollout): a new shim.

    Pinned so a spec edit that moves the fingerprint again is a deliberate release step,
    not a surprise every host discovers by being refused. Earlier releases keep theirs.
    """
    assert CURRENT == KNOWN_FINGERPRINTS["0.6.0"] == "de741ebd66bb"
    assert KNOWN_FINGERPRINTS["0.5.5"] == KNOWN_FINGERPRINTS["0.5.7"] == "d802528869b7"
    assert KNOWN_FINGERPRINTS["0.5.4"] == "26ae903f0aab"
    assert KNOWN_FINGERPRINTS["0.5.2"] == KNOWN_FINGERPRINTS["0.5.3"] == "1e1bfc69aca4"


def test_classify() -> None:
    assert classify(CURRENT, CURRENT) == "current"
    assert classify(OLDER, CURRENT) == "older"
    assert classify(NEWER, CURRENT) == "unknown"
    assert describe(OLDER) == f"{OLDER} (0.5.0–0.5.1)"
    assert describe(NEWER) == NEWER


def test_host_behind_gets_the_shim_update_advice() -> None:
    msg = shim_mismatch_message("web", OLDER, CURRENT)
    assert "shim-update web" in msg and "doctor --fix" in msg
    assert "0.5.0" in msg
    assert "no restart is needed" in msg


def test_host_ahead_is_told_to_update_the_agent_not_the_host() -> None:
    msg = shim_mismatch_message("web", NEWER, CURRENT)
    assert "uvx safereach@latest install" in msg
    assert "restart" in msg
    assert "no restart is needed" not in msg
    assert "safereach shim-update web" not in msg.replace("Do NOT run shim-update", "")


def _settings(tmp_path: Path) -> Settings:
    host = HostConfig(alias="web", hostname="10.0.0.1", user="diag")
    return Settings(hosts={"web": host}, source_path=tmp_path / "hosts.yaml")


@pytest.mark.parametrize(
    ("found", "says", "fixable"),
    [(OLDER, "!= expected", True), (NEWER, "newer shim", False)],
)
def test_doctor_rows_name_the_right_side(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, found: str, says: str, fixable: bool
) -> None:
    async def probe(self, host):
        return found, 0

    monkeypatch.setattr(cli.SSHPool, "shim_probe", probe)
    import asyncio

    rows = asyncio.run(cli._probe_hosts(_settings(tmp_path), CURRENT))
    assert rows[0][0] == cli.BAD and says in rows[0][2]

    pushed: list[str] = []
    monkeypatch.setattr(cli, "_build_shim", lambda: (tmp_path / "shim", CURRENT))
    monkeypatch.setattr(
        cli, "_update_shim", lambda h, *a: (pushed.append(h.alias), (True, "updated"))[1]
    )
    cli._fix_stale(rows, _settings(tmp_path), argparse.Namespace(force=False), CURRENT)
    assert bool(pushed) is fixable
    pushed.clear()
    cli._fix_stale(rows, _settings(tmp_path), argparse.Namespace(force=True), CURRENT)
    assert pushed == ["web"], "--force is the way through"


def test_shim_update_refuses_to_downgrade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text("hosts:\n  web:\n    hostname: 10.0.0.1\n    user: diag\n", encoding="utf-8")
    monkeypatch.setattr(cli, "_build_shim", lambda: (tmp_path / "shim", CURRENT))

    async def probe_one(settings, host):
        return NEWER, 0

    monkeypatch.setattr(cli, "_probe_one", probe_one)
    pushed: list[str] = []
    monkeypatch.setattr(
        cli, "_update_shim", lambda h, *a: (pushed.append(h.alias), (True, "updated"))[1]
    )

    args = cli.build_parser().parse_args(["--config", str(path), "shim-update", "web"])
    assert cli.cmd_shim_update(args) == 1
    assert pushed == []

    args = cli.build_parser().parse_args(["--config", str(path), "shim-update", "web", "--force"])
    assert cli.cmd_shim_update(args) == 0
    assert pushed == ["web"]


def test_shim_update_still_updates_an_older_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text("hosts:\n  web:\n    hostname: 10.0.0.1\n    user: diag\n", encoding="utf-8")
    monkeypatch.setattr(cli, "_build_shim", lambda: (tmp_path / "shim", CURRENT))

    async def probe_one(settings, host):
        return OLDER, 0

    monkeypatch.setattr(cli, "_probe_one", probe_one)
    pushed: list[str] = []
    monkeypatch.setattr(
        cli, "_update_shim", lambda h, *a: (pushed.append(h.alias), (True, "updated"))[1]
    )
    args = cli.build_parser().parse_args(["--config", str(path), "shim-update", "web"])
    assert cli.cmd_shim_update(args) == 0
    assert pushed == ["web"]
