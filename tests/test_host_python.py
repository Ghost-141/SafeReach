"""`enroll` checks the host's Python before it touches the host, and says what it is doing.

Seen live on Rocky 8 (python3 is 3.6.8): enrolment went silent for minutes, installed the
shim and the key line, and only then failed, on a SyntaxError. The probe runs for real
here, through `bash -c` in place of ssh, with a stand-in `python3` first on PATH.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from safereach import cli, discovery
from safereach.cli import build_parser

LOCAL = ["bash", "-c"]


def _text(capsys: pytest.CaptureFixture) -> str:
    out = capsys.readouterr()
    return " ".join((out.out + out.err).split())  # rich wraps at 80 columns


def _fake_python(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    exe = tmp_path / "python3"
    exe.write_text(f"#!/bin/sh\n{body}\n")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")


def test_the_probe_reads_a_real_interpreter() -> None:
    assert cli._host_python_ok("h", LOCAL) is True


@pytest.mark.parametrize(
    ("version", "ok"),
    [("2.7.18", False), ("3.6.8", False), ("3.7.0", True), ("3.10.4", True), ("4.0.0", True)],
)
def test_the_floor_is_3_7(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    version: str,
    ok: bool,
) -> None:
    _fake_python(tmp_path, monkeypatch, f"echo motd; echo SAFEREACH_PYTHON={version}")
    assert cli._host_python_ok("h", LOCAL) is ok
    text = _text(capsys)
    if not ok:
        assert f"python3 on this host is {version}" in text and "needs 3.7 or newer" in text
        assert "Nothing was changed on the host" in text and "python39" in text


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("exit 127", "python3 not found on this host"),
        ("echo 'ssh: [bad] refused' >&2; exit 255", "cannot connect (ssh: [bad] refused)"),
        ("echo garbage", "could not read the host's Python version (garbage)"),
    ],
)
def test_anything_but_a_clear_yes_is_a_no(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    body: str,
    expected: str,
) -> None:
    _fake_python(tmp_path, monkeypatch, body)
    assert cli._host_python_ok("h", LOCAL) is False
    assert expected in _text(capsys)


def test_a_silent_host_does_not_hang_enrolment(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    def hang(argv, **kw):  # noqa: ANN001, ANN003
        raise subprocess.TimeoutExpired(argv, kw["timeout"])

    monkeypatch.setattr(cli.subprocess, "run", hang)
    assert cli._host_python_ok("h", LOCAL) is False
    assert "no answer within 60s" in _text(capsys)


def test_hardened_ignores_a_python_only_the_operator_has(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The diag account cannot see the operator's pyenv, so it must not count."""
    _fake_python(tmp_path, monkeypatch, "echo SAFEREACH_PYTHON=3.12.0")
    monkeypatch.setattr(cli, "SYSTEM_PATH", str(tmp_path / "empty"))
    assert cli._host_python_ok("h", LOCAL) is True
    assert cli._host_python_ok("h", LOCAL, system=True) is False


# --- where enroll asks ----------------------------------------------------------------------


@pytest.fixture
def remote(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """`enroll` with every remote step recorded; hosts named old* have Python 3.6."""
    steps: list[tuple[str, str]] = []

    def run(argv, **kw):  # noqa: ANN001, ANN003
        assert cli.PYTHON_PROBE in argv[-1], f"unexpected remote command: {argv}"
        alias = argv[-2]
        steps.append(("python", alias))
        assert kw["stdin"] == subprocess.DEVNULL
        version = "3.6.8" if alias.startswith("old") else "3.9.1"
        return subprocess.CompletedProcess(argv, 0, f"SAFEREACH_PYTHON={version}\n", "")

    def record(step: str, result):  # noqa: ANN001, ANN202
        return lambda alias, *a, **k: steps.append((step, alias)) or result(alias)

    monkeypatch.setattr(cli, "subprocess", SimpleNamespace(**{**vars(subprocess), "run": run}))
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    monkeypatch.setattr(
        discovery,
        "resolve_alias",
        lambda a: SimpleNamespace(alias=a, hostname=f"{a}.x", user="me", port=22, status="ok"),
    )
    monkeypatch.setattr(discovery, "candidate_aliases", lambda *a: [])
    monkeypatch.setattr(cli, "_ensure_local_key", lambda: tmp_path / "key")
    monkeypatch.setattr(cli, "_build_shim", lambda: (tmp_path / "shim", "f"))
    monkeypatch.setattr(cli, "_next_steps_after_enroll", lambda *a, **k: None)
    monkeypatch.setattr(cli, "_ensure_sudo", record("sudo", lambda a: True))
    monkeypatch.setattr(cli, "_host_policy_sources", record("policy", lambda a: None))
    monkeypatch.setattr(cli, "_choose_log_sources", record("scan", lambda a: {}))
    host = {"user": "me", "port": 22, "description": "d"}
    for name in ("_enroll_one", "_enroll_hardened"):
        monkeypatch.setattr(
            cli, name, record("install", lambda a: {**host, "alias": a, "hostname": f"{a}.x"})
        )
    return steps


def _enroll(path: Path, *argv: str) -> int:
    args = build_parser().parse_args(["--config", str(path), "enroll", *argv, "--no-prompt"])
    return cli.cmd_enroll(args)


@pytest.mark.parametrize("mode", [[], ["--hardened"]])
def test_an_old_host_is_refused_before_anything_else_runs(
    tmp_path: Path, remote, capsys: pytest.CaptureFixture, mode: list[str]
) -> None:
    path = tmp_path / "hosts.yaml"
    assert _enroll(path, "old", *mode) == 1
    assert remote == [("python", "old")]
    assert not path.exists()
    assert "nothing was enrolled" in _text(capsys)


def test_one_old_host_does_not_stop_the_others(tmp_path: Path, remote) -> None:
    path = tmp_path / "hosts.yaml"
    assert _enroll(path, "old", "new") == 0
    assert {a for step, a in remote if step != "python"} == {"new"}
    assert "  new:" in path.read_text() and "old" not in path.read_text()


def test_name_with_two_hosts_is_still_refused(tmp_path: Path, remote) -> None:
    """Dropping the old host must not leave --name applying to whichever one remains."""
    with pytest.raises(SystemExit):
        _enroll(tmp_path / "hosts.yaml", "old", "new", "--name", "web")
    assert remote == []
