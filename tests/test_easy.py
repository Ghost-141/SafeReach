"""`setup` and `update`: what they decide, with enrol, install and the network stubbed."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from safereach import __version__, cli, discovery, easy
from safereach.discovery import DiscoveredHost
from safereach.install import adapters as ad

HOSTS = """\
hosts:
  web:
    ssh_config_host: web
    allow: [{allow}]
"""
ALL_TOOLS = ", ".join(cli.DEFAULT_ALLOW)


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Three agents (two registered), three ssh hosts (two reachable), nobody at a terminal."""
    w = SimpleNamespace(
        calls=[],
        asked=[],
        answers=[],
        path=tmp_path / "hosts.yaml",
        latest=__version__,
        rc={"enroll": 0, "install": 0, "tools": 0},
        fail_enroll=set(),
        entries={
            "cursor": {"command": "uvx", "args": ["safereach@0.1.0"]},
            "zed": {"command": "uvx", "args": ["safereach@0.1.0"]},
            "codex": None,
        },
        desktop=False,
        tty=False,
    )

    def enroll(args):  # noqa: ANN001, ANN202
        w.calls.append(("enroll", list(args.hosts), args.hardened, args.ask_sudo))
        args.enrolled = [h for h in args.hosts if h not in w.fail_enroll]
        return w.rc["enroll"]

    def ask(question: str) -> str:
        w.asked.append(question)
        return w.answers.pop(0)

    def probe(alias: str, timeout: int = 8) -> tuple[str, str]:
        return ("ok", "") if alias != "down" else ("unreachable", "no [route]")

    agents = lambda: [ad.ADAPTERS[n] for n in w.entries]  # noqa: E731
    monkeypatch.setattr(cli, "cmd_enroll", enroll)
    monkeypatch.setattr(
        cli,
        "cmd_install",
        lambda a: w.calls.append(("install", a.agents, a.config)) or w.rc["install"],
    )
    monkeypatch.setattr(
        cli, "cmd_tools", lambda a: w.calls.append(("tools", a.words, a.all)) or w.rc["tools"]
    )
    monkeypatch.setattr(cli, "_ask", ask)
    monkeypatch.setattr("sys.stdin.isatty", lambda: w.tty)
    monkeypatch.setattr(discovery, "candidate_aliases", lambda *a: ["web", "down", "db", "web2"])
    monkeypatch.setattr(
        discovery,
        "resolve_alias",
        lambda a: DiscoveredHost(alias=a, hostname="w.x" if a.startswith("web") else a, user="me"),
    )
    monkeypatch.setattr(discovery, "probe_alias", probe)
    monkeypatch.setattr(ad, "detect_all", agents)
    monkeypatch.setattr(ad, "_registered_entry", lambda a: w.entries[a.name])
    monkeypatch.setattr(
        ad,
        "read_registration",
        lambda a: (
            ad.Registration("registered", ad.pinned_version(w.entries[a.name]))
            if w.entries[a.name]
            else ad.Registration("absent")
        ),
    )
    monkeypatch.setattr(ad, "desktop_running", lambda: w.desktop)
    monkeypatch.setattr(easy, "latest_release", lambda: w.latest)
    w.run = lambda *argv: cli.main(["--config", str(w.path), *argv])
    return w


def _text(capsys: pytest.CaptureFixture) -> str:
    out = capsys.readouterr()
    return " ".join((out.out + out.err).split())


# --- setup ------------------------------------------------------------------------------


def test_enter_sets_up_every_reachable_server(world, capsys: pytest.CaptureFixture) -> None:
    world.tty, world.answers = True, [""]
    assert world.run("setup") == 0
    assert world.calls == [
        ("enroll", ["web", "db"], False, True),
        ("install", [], str(world.path)),
    ]
    text = _text(capsys)
    assert "skipped down: no [route]" in text
    assert "skipped web2: same server and account" in text
    assert "quit and reopen your agents" in text


def test_a_bad_answer_is_asked_again(world) -> None:
    world.tty, world.answers = True, ["9", "-oProxyCommand=x", "2, me@new"]
    assert world.run("setup") == 0
    assert world.calls[0][1] == ["db", "me@new"]
    assert len(world.asked) == 3


def test_none_sets_up_nothing(world) -> None:
    world.tty, world.answers = True, ["none"]
    assert world.run("setup") == 1
    assert world.calls == []


def test_without_a_terminal_it_never_guesses(world, capsys: pytest.CaptureFixture) -> None:
    assert world.run("setup") == 2
    assert world.calls == [] and world.asked == []
    assert "--yes" in _text(capsys)


def test_yes_and_named_servers_ask_nothing(world) -> None:
    world.tty = True
    assert world.run("setup", "--yes") == 0
    assert world.run("setup", "db", "--hardened") == 0
    assert [c for c in world.calls if c[0] == "enroll"] == [
        ("enroll", ["web", "db"], False, False),
        ("enroll", ["db"], True, True),
    ]
    assert world.asked == []


def test_running_setup_again_enrols_nothing(world) -> None:
    world.path.write_text(HOSTS.format(allow=ALL_TOOLS))
    assert world.run("setup") == 0
    assert [c[0] for c in world.calls] == ["install"]


def test_a_broken_hosts_file_is_not_taken_for_none(world, capsys: pytest.CaptureFixture) -> None:
    world.path.write_text("hosts: [unclosed")
    assert world.run("setup", "--yes") == 1
    assert world.calls == []
    assert "could not be read" in _text(capsys)


def test_a_server_that_failed_is_named_and_fails_the_run(
    world, capsys: pytest.CaptureFixture
) -> None:
    world.fail_enroll = {"db"}
    assert world.run("setup", "web", "db") == 1
    text = _text(capsys)
    assert "setup db" in text and "is set up. Last step" not in text
    assert world.calls[-1][0] == "install", "the server that worked is still connected"


def test_agents_are_not_touched_when_no_server_was_enrolled(world) -> None:
    world.rc["enroll"] = 1
    assert world.run("setup", "db") == 1
    assert [c[0] for c in world.calls] == ["enroll"]


# --- update -----------------------------------------------------------------------------


def test_update_moves_only_agents_that_have_it(world) -> None:
    world.path.write_text(HOSTS.format(allow=ALL_TOOLS))
    assert world.run("update") == 0
    assert world.calls == [("install", ["cursor", "zed"], str(world.path))]


def test_update_without_any_registered_agent_points_at_setup(
    world, capsys: pytest.CaptureFixture
) -> None:
    world.entries = {"codex": None}
    assert world.run("update") == 1
    assert world.calls == [] and "setup" in _text(capsys)


def test_update_keeps_the_config_the_agents_use(world) -> None:
    world.path.write_text(HOSTS.format(allow=ALL_TOOLS))
    for entry in world.entries.values():
        if entry:
            entry["args"] += ["--config", str(world.path)]
    assert cli.main(["update"]) == 0
    assert world.calls == [("install", ["cursor", "zed"], str(world.path))]


def test_update_refuses_to_pick_between_two_configs(world) -> None:
    world.entries["zed"]["args"] += ["--config", "/other.yaml"]
    assert cli.main(["update"]) == 1
    assert world.calls == []


@pytest.mark.parametrize(
    ("tty", "argv", "answers", "permitted"),
    [
        (True, [], ["y"], True),
        (True, [], [""], False),
        (True, ["--yes"], [], False),
        (False, [], [], False),
    ],
)
def test_new_commands_need_a_person_to_say_yes(
    world, tty: bool, argv: list[str], answers: list[str], permitted: bool
) -> None:
    world.path.write_text(HOSTS.format(allow="df, grep"))
    world.tty, world.answers = tty, list(answers)
    assert world.run("update", *argv) == 0
    assert (("tools", ["add"], ["defaults"]) in world.calls) is permitted


def test_a_failed_install_is_not_reported_as_done(world, capsys: pytest.CaptureFixture) -> None:
    world.path.write_text(HOSTS.format(allow=ALL_TOOLS))
    world.rc["install"] = 1
    assert world.run("update") == 1
    assert "did not finish" in _text(capsys)


def test_open_claude_desktop_is_waited_for_only_when_it_will_change(world) -> None:
    world.path.write_text(HOSTS.format(allow=ALL_TOOLS))
    world.tty = world.desktop = True
    world.entries = {"claude-desktop": {"command": "uvx", "args": ["safereach@0.1.0"]}}
    world.answers = [""]
    assert world.run("update") == 0
    assert len(world.asked) == 1
    world.entries["claude-desktop"]["args"] = [f"safereach@{__version__}"]
    assert world.run("update") == 0
    assert len(world.asked) == 1


def _handover(world, monkeypatch: pytest.MonkeyPatch, *, ephemeral: bool, prefix: Path) -> list:
    ran: list[list[str]] = []
    fake = SimpleNamespace(
        run=lambda argv, **k: ran.append(argv) or subprocess.CompletedProcess(argv, 0)
    )
    monkeypatch.setattr(easy, "subprocess", fake)
    monkeypatch.setattr(easy, "is_ephemeral", lambda: ephemeral)
    monkeypatch.setattr(easy.sys, "prefix", str(prefix))
    monkeypatch.setattr(easy.shutil, "which", lambda b: f"/bin/{b}")
    world.latest = "99.0.0"
    return ran


def test_an_old_version_hands_over_to_the_newest(
    world, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ran = _handover(world, monkeypatch, ephemeral=True, prefix=tmp_path)
    assert world.run("update", "--yes") == 0
    config = ["--config", str(world.path)]
    assert ran == [["uvx", "--refresh", "safereach@99.0.0", *config, "update", "--yes"]]
    assert world.calls == [], "the old version must not touch agents or hosts itself"


def test_a_uv_tool_install_is_upgraded_too(
    world, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "uv-receipt.toml").write_text("")
    ran = _handover(world, monkeypatch, ephemeral=False, prefix=tmp_path)
    assert world.run("update") == 0
    assert ran[1] == ["uv", "tool", "install", "safereach==99.0.0"]


def test_pypi_out_of_reach_still_updates_to_this_version(
    world, capsys: pytest.CaptureFixture
) -> None:
    world.path.write_text(HOSTS.format(allow=ALL_TOOLS))
    world.latest = None
    assert world.run("update") == 0
    assert "could not ask PyPI" in _text(capsys)


REAL_LATEST = easy.latest_release


@pytest.mark.parametrize(
    ("body", "expected"),
    [(json.dumps({"info": {"version": "1.2.3"}}), "1.2.3"), ("<html>", None), ("{}", None)],
)
def test_latest_release_reads_pypi(
    monkeypatch: pytest.MonkeyPatch, body: str, expected: str | None
) -> None:
    monkeypatch.setattr(easy.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(body.encode()))
    assert REAL_LATEST() == expected


def test_setup_may_ask_for_a_sudo_password_though_it_asks_nothing_else(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt: "pw")
    monkeypatch.setattr(cli.sudo, "has_password", lambda argv: False)
    monkeypatch.setattr(cli.sudo, "passwordless", lambda argv: False)
    monkeypatch.setattr(cli.sudo, "verify", lambda argv, pw: True)
    monkeypatch.setattr(cli.sudo, "set_password", lambda argv, pw: None)
    args = SimpleNamespace(no_prompt=True)
    assert cli._ensure_sudo("h", args, []) is False
    args.ask_sudo = True
    assert cli._ensure_sudo("h", args, []) is True
