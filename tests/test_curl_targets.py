"""`safereach curl`: finding app ports, and editing the list on the host and in hosts.yaml."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from safereach import cli, curltargets, hostlogs, hostsfile
from safereach.config import load_settings
from safereach.validator import Rejected

SS = """\
LISTEN 0 511        127.0.0.1:3080      0.0.0.0:*    users:(("node",pid=9,fd=20))
LISTEN 0 4096         0.0.0.0:8188      0.0.0.0:*    users:(("docker-proxy",pid=7,fd=4))
LISTEN 0 4096            [::]:8188         [::]:*    users:(("docker-proxy",pid=8,fd=4))
LISTEN 0 128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=1,fd=3))
LISTEN 0 511        127.0.0.1:6379      0.0.0.0:*
LISTEN 0 4096      10.0.0.5%eth0:9000   0.0.0.0:*
LISTEN 0 4096   127.0.0.53%lo:53        0.0.0.0:*
LISTEN 0 4096       127.0.0.1:2377      0.0.0.0:*
LISTEN 0 511                *:80              *:*    users:(("caddy",pid=5,fd=3))
"""
FACTS = {
    "ok": True,
    "listeners": hostlogs._parse_ss(SS),
    "containers": hostlogs._parse_published("comfy\t0.0.0.0:8188->8188/tcp, [::]:8188->8188/tcp\n"),
}


def test_scan_groups_by_port_and_leaves_out_what_is_not_http() -> None:
    items, skipped = curltargets.build_listeners(
        FACTS, ["localhost", "127.0.0.1"], ["localhost:2377", "127.0.0.1:2377"]
    )
    assert [(i.port, i.label, i.permitted) for i in items] == [
        (80, "caddy", True),
        (3080, "node", False),
        (8188, "container comfy", False),
        (9000, "unknown process", False),
    ]
    assert items[1].targets == ["localhost:3080", "127.0.0.1:3080"]
    assert items[3].targets == ["10.0.0.5:9000"]  # not on loopback, so only where it listens
    assert skipped == ["22 (SSH)", "53 (DNS)", "2377 (Docker API)", "6379 (Redis)"]


def test_nothing_is_preselected_and_enter_adds_nothing() -> None:
    items, skipped = curltargets.build_listeners(FACTS, [], [])
    assert not any(i.selected for i in items)
    assert curltargets.choose("web", items, skipped, lambda _: "", lambda _: None) == []


def test_choose_toggles_and_ignores_a_line_it_does_not_understand() -> None:
    items, skipped = curltargets.build_listeners(FACTS, ["localhost", "127.0.0.1"], [])
    answers = iter(["2 rm -rf 3", "1 2", ""])
    shown: list[str] = []
    got = curltargets.choose("web", items, skipped, lambda _: next(answers), shown.append)
    assert got == ["localhost:2377", "127.0.0.1:2377"]  # item 1 (port 80) is permitted already
    assert any("not understood" in s for s in shown)


def test_process_names_from_the_host_are_made_safe_to_print() -> None:
    facts = {"listeners": [{"addr": "*", "port": 9999, "process": "[red]x\x1b[2J"}]}
    items, _ = curltargets.build_listeners(facts, [], [])
    assert "[" not in items[0].label and "\x1b" not in items[0].label


@pytest.mark.parametrize(
    ("raw", "want"),
    [
        ("3080", ["localhost:3080", "127.0.0.1:3080"]),
        ("LocalHost:3080", ["localhost:3080"]),
        ("10.0.0.5:9000", ["10.0.0.5:9000"]),
        ("[::1]:3080", ["[::1]:3080"]),
        ("api.internal", ["api.internal"]),
    ],
)
def test_parse_target(raw: str, want: list[str]) -> None:
    assert curltargets.parse_target(raw) == want


@pytest.mark.parametrize(
    "raw",
    ["", "0", "70000", "localhost:0", "http://localhost:3080", "a b", "*", "x:1/p", 'x"]', "-k"],
)
def test_parse_target_refuses(raw: str) -> None:
    with pytest.raises(Rejected):
        curltargets.parse_target(raw)


HOSTS = """\
# mine
defaults:
  audit_log: /tmp/a.jsonl
hosts:
  web:  # the app
    hostname: 10.0.0.1
    user: diag
    key: /k
    docker_host: tcp://127.0.0.1:2375
    # why these
    curl_targets: [localhost, 127.0.0.1]
    description: "x"

  db:
    hostname: 10.0.0.2
    user: diag
    key: /k
"""


@pytest.mark.parametrize(
    "old",
    [
        "    curl_targets: [localhost, 127.0.0.1]\n",
        "    curl_targets:\n      - localhost\n      - 127.0.0.1\n",
        "    curl_targets:\n    - localhost\n    - 127.0.0.1\n",
        "    curl_targets: [localhost,\n      127.0.0.1]\n",
        "    curl_targets: [\n      localhost\n    ]\n",
    ],
)
def test_set_field_replaces_every_yaml_layout_and_nothing_else(old: str) -> None:
    text = HOSTS.replace("    curl_targets: [localhost, 127.0.0.1]\n", old)
    new = '    curl_targets: ["[::1]:80"]'
    assert hostsfile.set_field(text, "web", "curl_targets", new) == text.replace(old, new + "\n")


def test_set_field_adds_a_missing_field_to_the_last_host() -> None:
    out = hostsfile.set_field(HOSTS, "db", "curl_targets", '    curl_targets: ["localhost:1"]')
    assert out == HOSTS + '    curl_targets: ["localhost:1"]\n'


def test_set_field_refuses_a_layout_it_cannot_edit() -> None:
    with pytest.raises(RuntimeError):
        hostsfile.set_field(
            "hosts: {web: {user: x}}\n", "web", "curl_targets", "    curl_targets: []"
        )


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
        return 0, {**FACTS, "previous": ["localhost", "127.0.0.1"]}, ""

    monkeypatch.setattr(cli.logsources, "run_hostlogs", run)
    monkeypatch.setattr(cli, "_admin_ssh_argv", lambda *a: ["ssh", "web"])
    return calls


def _cli(config: Path, *words: str) -> int:
    return cli.main(["--config", str(config), "curl", *words])


def test_add_updates_the_host_then_hosts_yaml(config: Path, host_side: list) -> None:
    assert _cli(config, "add", "web", "3080") == 0
    want = ["localhost", "127.0.0.1", "localhost:3080", "127.0.0.1:3080"]
    assert host_side == [("curl", {"curl_targets": want})]
    assert load_settings(config).host("web").curl_targets == want
    assert "# why these" in config.read_text() and "# mine" in config.read_text()
    assert _cli(config, "add", "web", "3080") == 0  # again: nothing to do
    assert len(host_side) == 1
    assert _cli(config, "remove", "web", "3080") == 0
    assert load_settings(config).host("web").curl_targets == ["localhost", "127.0.0.1"]


def test_the_docker_proxy_port_is_never_added(config: Path, host_side: list) -> None:
    assert _cli(config, "add", "web", "2375") == 2
    assert host_side == [] and config.read_text() == HOSTS


def test_a_failed_host_update_leaves_hosts_yaml_alone(
    config: Path, monkeypatch: pytest.MonkeyPatch, host_side: list
) -> None:
    monkeypatch.setattr(cli.logsources, "run_hostlogs", lambda *a, **k: (1, None, "boom"))
    assert _cli(config, "add", "web", "3080") == 1
    assert config.read_text() == HOSTS


def test_scan_without_a_terminal_changes_nothing(
    config: Path, host_side: list, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _cli(config, "scan", "web", "--no-prompt") == 0
    assert [m for m, _ in host_side] == ["listeners"]
    assert config.read_text() == HOSTS
    assert "3080" in capsys.readouterr().err


@pytest.mark.parametrize("words", [["add", "web"], ["scan"], ["list", "web", "x"]])
def test_bad_usage(config: Path, host_side: list, words: list[str]) -> None:
    assert _cli(config, *words) == 2


def test_host_side_write_keeps_the_rest_of_the_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = tmp_path / "config.json"
    policy.write_text(json.dumps({"allow": ["curl"], "digest_key": "k", "curl_targets": ["a"]}))
    policy.chmod(0o640)
    monkeypatch.setattr(hostlogs, "ROOT_POLICY", str(tmp_path / "absent"))
    monkeypatch.setattr(hostlogs, "USER_POLICY", str(policy))
    assert hostlogs.curl({"curl_targets": ["b:1"]}) == 0
    assert json.loads(capsys.readouterr().out)["previous"] == ["a"]
    assert json.loads(policy.read_text()) == {
        "allow": ["curl"],
        "digest_key": "k",
        "curl_targets": ["b:1"],
    }
    assert policy.stat().st_mode & 0o777 == 0o640
    assert hostlogs.curl({"curl_targets": "b:1"}) == 1


def test_reenrolment_keeps_targets_in_both_places_even_after_a_rename(tmp_path: Path) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text(
        "hosts:\n  app:\n    ssh_config_host: web-1\n    curl_targets: ['localhost:3080']\n"
    )
    settings = load_settings(path)
    kept = cli._existing_curl_targets(settings, "web-1")
    assert kept == ["localhost:3080"]
    assert cli._existing_curl_targets(settings, "new") == ["localhost", "127.0.0.1"]
    block = cli._host_block(
        "app",
        {"alias": "web-1", "hostname": "h", "user": "u", "port": 22, "description": "d"},
        via_ssh_config=True,
        elevated=[],
        log_paths=[],
        sources={},
        curl_targets=kept,
        allow=["df", "kubectl"],
    )
    assert yaml.safe_load("\n".join(["hosts:", *block]))["hosts"]["app"]["curl_targets"] == kept
    assert "    allow: [df, kubectl]" in block
