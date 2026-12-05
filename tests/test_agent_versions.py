"""What version each agent runs (0.5.3 items 6–8).

Seen live: doctor said "Claude Desktop: registered" while Desktop was pinned to 0.5.0,
Claude Code was missing from the check entirely, and the 0.5.0 pin came back after
`install` because the running app wrote its config over the change.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from safereach import __version__, cli
from safereach.install import adapters as ad


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(ad, "_home", lambda: tmp_path)
    monkeypatch.setattr(ad.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(ad, "_has", lambda b: b == "claude")
    monkeypatch.setattr(ad, "desktop_running", lambda: False)
    monkeypatch.setattr(ad, "server_processes", lambda: [])
    # Never probe the real hosts in ~/.config/safereach from a unit test.
    monkeypatch.setattr(cli, "_check_hosts_after_install", lambda args: 0)
    return tmp_path


def _desktop(home: Path, entry: dict | None) -> Path:
    path = home / "Library/Application Support/Claude/claude_desktop_config.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    servers = {"other": {"command": "x"}}
    if entry is not None:
        servers["safereach"] = entry
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return path


def _claude_code(home: Path, entry: dict | None) -> None:
    data = {"mcpServers": {"safereach": entry}} if entry else {"projects": {}}
    (home / ".claude.json").write_text(json.dumps(data), encoding="utf-8")


def _rows() -> dict[str, tuple[str, str]]:
    return {label: (marker, detail) for marker, label, detail in cli._agent_rows()}


@pytest.mark.parametrize(
    ("version", "marker", "says"),
    [
        ("0.5.0", cli.BAD, f"0.5.0 — this is {__version__}; run `safereach install`"),
        (__version__, cli.OK, f"registered ({__version__})"),
        (None, cli.WARN, "unpinned"),
    ],
)
def test_doctor_reports_the_pinned_version(
    home: Path, version: str | None, marker: str, says: str
) -> None:
    pkg = f"safereach@{version}" if version else "safereach"
    _desktop(home, {"command": "uvx", "args": [pkg]})
    _claude_code(home, {"type": "stdio", "command": "uvx", "args": [pkg]})
    rows = _rows()
    for agent in ("Claude Desktop", "Claude Code"):
        assert rows[agent][0] == marker, rows
        assert says in rows[agent][1]


def test_claude_code_not_registered_is_reported_not_skipped(home: Path) -> None:
    _claude_code(home, None)
    assert _rows()["Claude Code"] == ("  ", "not registered")
    assert "Claude Code" in cli._agents_needing_install()


def test_pinned_version_forms() -> None:
    assert ad.pinned_version({"command": "uvx", "args": ["safereach@0.5.2"]}) == "0.5.2"
    assert ad.pinned_version({"command": "uvx", "args": ["--from", "safereach==0.4.0"]}) == "0.4.0"
    assert ad.pinned_version({"command": "/usr/local/bin/safereach"}) is None
    assert ad.pinned_version({"command": "uvx", "args": ["notsafereach@1.0"]}) is None


def test_codex_toml_is_read(home: Path) -> None:
    path = home / ".codex" / "config.toml"
    path.parent.mkdir()
    path.write_text('[mcp_servers.safereach]\ncommand = "uvx"\nargs = ["safereach@0.5.0"]\n')
    reg = ad.read_registration(ad.ADAPTERS["codex"])
    assert (reg.state, reg.version) == ("registered", "0.5.0")


def test_server_processes_reads_versions(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    env = tmp_path / "archive"
    (env / "bin").mkdir(parents=True)
    (env / "lib/python3.13/site-packages/safereach-0.5.0.dist-info").mkdir(parents=True)
    ps = "\n".join(
        [
            "101 1 uv tool uvx safereach@0.5.2",
            f"102 1 {env}/bin/python {env}/bin/safereach",
            "103 1 uvx safereach@0.5.2 doctor",  # a subcommand, not a server
            "104 1 /usr/bin/python3 -m safereach --config /x/hosts.yaml",
            "105 1 vim safereach.md",
            "106 1 uvx safereach@0.4.0",
            f"107 106 {env}/bin/python {env}/bin/safereach",  # 106's child: one server
        ]
    )

    def fake_run(argv, **kw):
        return subprocess.CompletedProcess(argv, 0, ps, "")

    monkeypatch.setattr(ad.subprocess, "run", fake_run)
    found = {pid: version for pid, version, _ in ad.server_processes()}
    assert found == {101: "0.5.2", 102: "0.5.0", 104: "?", 106: "0.4.0"}


def test_doctor_processes_flags_older_servers(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setattr(
        ad, "server_processes", lambda: [(1, "0.5.0", "x"), (2, __version__, "y"), (3, "?", "z")]
    )
    assert cli._report_processes() == 1


# --------------------------------------------------------------------------------------
# install: read-back, the running-Desktop warning, and who needs a restart
# --------------------------------------------------------------------------------------


def _install(*argv: str) -> int:
    args = cli.build_parser().parse_args(["install", *argv])
    return cli.cmd_install(args)


def test_install_reads_the_config_back(home: Path, capsys: pytest.CaptureFixture) -> None:
    path = _desktop(home, {"command": "uvx", "args": ["safereach@0.5.0"]})
    assert _install("claude-desktop", "--launcher", "uvx") == 0
    err = capsys.readouterr().err
    assert f"reads back as {__version__}" in err
    assert "Restart Claude Desktop" in err
    data = json.loads(path.read_text())
    assert data["mcpServers"]["safereach"]["args"] == [f"safereach@{__version__}"]
    assert data["mcpServers"]["other"] == {"command": "x"}, "another server was touched"


def test_install_fails_when_the_config_does_not_say_what_was_written(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _desktop(home, {"command": "uvx", "args": ["safereach@0.5.0"]})
    # The running app writes its old copy straight back.
    monkeypatch.setattr(
        ad,
        "read_registration",
        lambda a: ad.Registration("registered", "0.5.0", "uvx safereach@0.5.0"),
    )
    assert _install("claude-desktop", "--launcher", "uvx") == 1
    assert "its config says 0.5.0" in capsys.readouterr().err


def test_install_warns_when_desktop_is_running(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _desktop(home, None)
    monkeypatch.setattr(ad, "desktop_running", lambda: True)
    assert _install("claude-desktop", "--launcher", "uvx") == 0
    assert "Claude Desktop is running: quit it" in capsys.readouterr().err


def test_install_names_older_running_servers(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _desktop(home, {"command": "uvx", "args": [f"safereach@{__version__}"]})
    monkeypatch.setattr(ad, "server_processes", lambda: [(7, "0.5.0", "uvx safereach@0.5.0")])
    assert _install("claude-desktop", "--launcher", "uvx") == 0
    err = capsys.readouterr().err
    assert "already up to date" in err
    assert "servers from 0.5.0 are still running" in err


def test_desktop_running_matches_the_app_not_claude_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ad.platform, "system", lambda: "Darwin")

    def ps(comm: str):
        return lambda argv, **kw: subprocess.CompletedProcess(argv, 0, comm, "")

    monkeypatch.setattr(
        ad.subprocess, "run", ps("/Applications/Claude.app/Contents/MacOS/Claude\n")
    )
    assert ad.desktop_running()
    monkeypatch.setattr(
        ad.subprocess,
        "run",
        ps("/x/claude-code/2.1/claude.app/Contents/MacOS/claude\n/usr/bin/claude\n"),
    )
    assert not ad.desktop_running()


# --------------------------------------------------------------------------------------
# enroll's next step
# --------------------------------------------------------------------------------------


def test_enroll_suggests_install_only_when_needed(
    home: Path, capsys: pytest.CaptureFixture
) -> None:
    _desktop(home, {"command": "uvx", "args": ["safereach@0.5.0"]})
    _claude_code(home, {"command": "uvx", "args": [f"safereach@{__version__}"]})
    cli._next_steps_after_enroll()
    err = capsys.readouterr().err
    assert "safereach install" in err and "Claude Desktop" in err

    _desktop(home, {"command": "uvx", "args": [f"safereach@{__version__}"]})
    cli._next_steps_after_enroll()
    err = capsys.readouterr().err
    assert "safereach install" not in err
    assert "restart your agents" in err


# --------------------------------------------------------------------------------------
# install checks which hosts this version will refuse
# --------------------------------------------------------------------------------------


def _check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, states, *argv: str) -> int:
    path = tmp_path / "hosts.yaml"
    path.write_text("hosts:\n  a:\n    hostname: h\n    user: u\n")

    async def fake(settings, expected):
        return states

    monkeypatch.setattr(cli, "_shim_states", fake)
    return cli._check_hosts_after_install(
        cli.build_parser().parse_args(["--config", str(path), "install", *argv])
    )


def test_install_only_reports_with_no_host_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _check(
        tmp_path,
        monkeypatch,
        [
            ("dgx", "older", "230f8a1d93ee"),
            ("web", "current", "x"),
            ("gone", "unreachable", "timed out"),
        ],
        "--no-host-update",
    )
    err = capsys.readouterr().err
    assert "1 host(s) still run an older shim" in err and "dgx (230f8a1d93ee (0.5.0–0.5.1))" in err
    assert "safereach doctor --fix" in err
    assert "could not check: gone: timed out" in err
    assert "up to date: web" in err


def test_install_says_when_no_host_needs_an_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _check(tmp_path, monkeypatch, [("a", "current", "x"), ("b", "current", "x")])
    err = capsys.readouterr().err
    assert "every host runs shim" in err and "doctor --fix" not in err


def test_install_does_not_advise_updating_a_newer_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _check(tmp_path, monkeypatch, [("a", "unknown", "ffffffffffff")])
    err = capsys.readouterr().err
    assert "newer shim than this version on: a" in err and "doctor --fix" not in err


def test_install_updates_older_hosts_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setattr(cli, "_build_shim", lambda: (tmp_path / "shim", "1e1bfc69aca4"))
    updated: list[str] = []

    def update(host, settings, args, shim, expected):
        updated.append(host.alias)
        return True, "updated to 1e1bfc69aca4 (root), verified with the enrolled key"

    monkeypatch.setattr(cli, "_update_shim", update)
    path = tmp_path / "hosts.yaml"
    path.write_text(
        "hosts:\n"
        + "".join(f"  {a}:\n    hostname: {a}\n    user: u\n" for a in ("old", "new", "cur"))
    )

    async def fake(settings, expected):
        return [
            ("old", "older", "230f8a1d93ee"),
            ("new", "unknown", "ffffffffffff"),
            ("cur", "current", "1e1bfc69aca4"),
        ]

    monkeypatch.setattr(cli, "_shim_states", fake)
    args = cli.build_parser().parse_args(["--config", str(path), "install"])
    assert cli._check_hosts_after_install(args) == 0
    assert updated == ["old"], "only the host that is behind is updated; never a newer one"
    err = capsys.readouterr().err
    assert "updating 1 host(s)" in err and "left alone" in err
    assert "up to date: cur, old" in err


def test_a_failed_host_update_fails_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setattr(cli, "_build_shim", lambda: (tmp_path / "shim", "1e1bfc69aca4"))
    monkeypatch.setattr(cli, "_update_shim", lambda *a: (False, "sudo needs a password"))
    failed = _check(tmp_path, monkeypatch, [("a", "older", "230f8a1d93ee")])
    assert failed == 1
    assert "safereach doctor --fix" in capsys.readouterr().err


def test_uninstall_never_touches_hosts() -> None:
    args = cli.build_parser().parse_args(["uninstall", "cursor"])
    assert args.no_host_check and args.no_host_update
