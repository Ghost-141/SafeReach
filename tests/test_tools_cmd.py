"""`safereach tools`: which commands the agent may run on a host, on both sides."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from safereach import cli, hostlogs
from safereach.config import load_command_spec, load_settings

HOSTS = """\
# mine
hosts:
  web:  # the app
    hostname: 10.0.0.1
    user: diag
    key: /k
    allow: [df, grep, docker]
    # why these
    curl_targets: [localhost]

  db:
    hostname: 10.0.0.2
    user: diag
    key: /k
    allow: [df]
"""


@pytest.fixture
def config(tmp_path: Path) -> Path:
    path = tmp_path / "hosts.yaml"
    path.write_text(HOSTS)
    return path


@pytest.fixture
def host_side(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict]]:
    calls: list[tuple[str, dict]] = []

    def run(_argv: list[str], mode: str, params: dict, *, sudo: bool, **_: object):  # noqa: ANN202
        calls.append((mode, params))
        return 0, {"ok": True, "previous": ["df", "grep", "docker"]}, ""

    monkeypatch.setattr(cli.logsources, "run_hostlogs", run)
    monkeypatch.setattr(cli, "_admin_ssh_argv", lambda *a: ["ssh", "x"])
    return calls


def _cli(config: Path, *words: str) -> int:
    return cli.main(["--config", str(config), "tools", *words])


def test_add_and_remove_change_the_host_then_hosts_yaml(
    config: Path, host_side: list, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _cli(config, "add", "web", "kubectl", "nvidia-smi") == 0
    want = ["df", "grep", "docker", "kubectl", "nvidia-smi"]
    assert host_side == [("tools", {"allow": want})]
    assert load_settings(config).host("web").allow == want
    assert load_settings(config).host("db").allow == ["df"]
    assert "# why these" in config.read_text() and "# the app" in config.read_text()
    assert "cannot read secrets" in " ".join(capsys.readouterr().err.split())
    assert _cli(config, "add", "web", "kubectl") == 0
    assert len(host_side) == 1, "nothing to do, so nothing is sent"
    assert _cli(config, "remove", "web", "kubectl", "nvidia-smi") == 0
    assert load_settings(config).host("web").allow == ["df", "grep", "docker"]


def test_defaults_on_every_host(config: Path, host_side: list) -> None:
    assert _cli(config, "add", "--all", "defaults") == 0
    assert len(host_side) == 2
    assert _cli(config, "--all") == 0
    for alias in ("web", "db"):
        assert set(load_settings(config).host(alias).allow) == set(cli.DEFAULT_ALLOW)


def test_kubectl_is_not_a_default_and_every_default_has_rules() -> None:
    assert "kubectl" not in cli.DEFAULT_ALLOW
    assert set(cli.DEFAULT_ALLOW) <= set(load_command_spec())


@pytest.mark.parametrize(
    "words",
    [
        [],
        ["add", "web"],
        ["add", "--all"],
        ["add", "web", "bash"],
        ["add", "web", "df", "rm"],
        ["web", "extra"],
    ],
)
def test_bad_usage_changes_nothing(config: Path, host_side: list, words: list[str]) -> None:
    assert _cli(config, *words) == 2
    assert host_side == [] and config.read_text() == HOSTS


@pytest.mark.parametrize("words", [["remove", "db", "df"], ["remove", "web", "zgrep"]])
def test_refused_removals(config: Path, host_side: list, words: list[str]) -> None:
    if "zgrep" in words:
        config.write_text(HOSTS.replace("grep, docker", "grep, zgrep, docker"))
    before = config.read_text()
    assert _cli(config, *words) == 1
    assert host_side == [] and config.read_text() == before


def test_a_failed_host_update_leaves_hosts_yaml_alone(
    config: Path, monkeypatch: pytest.MonkeyPatch, host_side: list
) -> None:
    monkeypatch.setattr(cli.logsources, "run_hostlogs", lambda *a, **k: (1, None, "boom"))
    assert _cli(config, "add", "web", "kubectl") == 1
    assert config.read_text() == HOSTS


def test_list_shows_what_can_be_added(
    config: Path, host_side: list, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _cli(config, "web") == 0
    err = capsys.readouterr().err
    assert "web permits: df, docker, grep, zgrep" in err
    assert "kubectl" in err.split("can be added")[1]
    assert host_side == []


def test_host_side_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = tmp_path / "config.json"
    policy.write_text(json.dumps({"allow": ["df"], "digest_key": "k"}))
    monkeypatch.setattr(hostlogs, "ROOT_POLICY", str(tmp_path / "absent"))
    monkeypatch.setattr(hostlogs, "USER_POLICY", str(policy))
    assert hostlogs.tools({"allow": ["df", "ps"]}) == 0
    assert json.loads(capsys.readouterr().out)["previous"] == ["df"]
    assert json.loads(policy.read_text()) == {"allow": ["df", "ps"], "digest_key": "k"}
    assert hostlogs.tools({"allow": []}) == 1
    assert hostlogs.tools({"allow": "df"}) == 1
    assert json.loads(policy.read_text())["allow"] == ["df", "ps"]


def test_reenrolment_keeps_the_list_in_both_places(tmp_path: Path) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text("hosts:\n  app:\n    ssh_config_host: web-1\n    allow: [df, kubectl]\n")
    settings = load_settings(path)
    kept = cli._existing_allow(settings, "web-1")
    assert kept == ["df", "kubectl"]
    assert cli._existing_allow(settings, "new") == cli.DEFAULT_ALLOW
    assert cli._allow_line(kept) == "    allow: [df, kubectl]"
