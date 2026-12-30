"""`enroll` merges into hosts.yaml instead of replacing it (0.5.3, item 1).

Seen live: `enroll dgx --hardened` replaced a four-host file with dgx alone, with no
warning and no backup. These tests run `cmd_enroll` for real with only the remote half
stubbed out, and compare the file byte for byte.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from safereach import cli, hostsfile
from safereach.cli import build_parser

#: The real policy read, saved before the fixture stubs it out.
REAL_POLICY_READ = cli._host_policy_sources

THREE_HOSTS = """\
# My fleet. Hand-written; keep these comments.

defaults:
  audit_log: ~/.local/state/safereach/audit.jsonl
  connect_timeout: 12

hosts:
  # the web tier
  web:
    ssh_config_host: web
    description: "front"
    allow: [journalctl, tail]
    curl_targets: [localhost]

  db:
    hostname: 10.0.0.5
    user: ops
    port: 2200
    description: "database"   # trailing comment
    log_paths: [/opt/db/logs/]
    log_sources:
      pg: {"kind": "file", "dir": "/var/log/postgresql/", "glob": "*.log"}

  cache:
    ssh_config_host: cache
    description: "redis"
"""


def _block(text: str, key: str) -> str:
    lines = text.splitlines(keepends=True)
    span = hostsfile.block_span(lines, key)
    assert span, f"{key} missing from:\n{text}"
    return "".join(lines[span[0] : span[1]])


@pytest.fixture
def stub_remote(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Everything `cmd_enroll` does on a host, replaced by a record of what it was asked."""
    calls: dict[str, list] = {"plain": [], "hardened": [], "sources": []}
    monkeypatch.setattr(cli, "_ensure_local_key", lambda: tmp_path / "key")
    monkeypatch.setattr(cli, "_build_shim", lambda: (tmp_path / "shim", "1e1bfc69aca4"))
    monkeypatch.setattr(cli, "KEY_PATH", tmp_path / "keys" / "id_ed25519_safereach")
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    monkeypatch.setattr(cli, "_next_steps_after_enroll", lambda *a, **k: None)
    monkeypatch.setattr(cli, "_host_python_ok", lambda *a, **k: True)
    monkeypatch.setattr(cli, "_host_policy_sources", lambda *a, **k: None)
    monkeypatch.setattr(cli.sudo, "passwordless", lambda argv: True)

    from safereach import discovery

    def resolve(alias: str):
        return SimpleNamespace(
            alias=alias, hostname=f"{alias}.example", user="me", port=22, status="ok"
        )

    monkeypatch.setattr(discovery, "resolve_alias", resolve)
    monkeypatch.setattr(discovery, "candidate_aliases", lambda *a: ["web", "cache", "dgx"])

    def choose(alias, ssh_argv, existing, args, *, sudo):
        calls["sources"].append((alias, dict(existing)))
        return dict(existing)

    monkeypatch.setattr(cli, "_choose_log_sources", choose)

    def plain(alias, shim, expected, settings, elevated=None, log_paths=None, log_sources=None):
        calls["plain"].append((alias, list(log_paths or []), dict(log_sources or {})))
        return {
            "alias": alias,
            "hostname": f"{alias}.example",
            "user": "me",
            "port": 22,
            "description": f"me@{alias}.example",
        }

    def hardened(alias, shim, expected, diag_user, *rest, **kw):
        calls["hardened"].append(alias)
        return {
            "alias": alias,
            "hostname": f"{alias}.example",
            "user": diag_user,
            "port": 22,
            "description": f"{diag_user}@{alias}.example (hardened)",
            "docker_host": "unix:///run/safereach/docker.sock",
            "hardened": True,
        }

    monkeypatch.setattr(cli, "_enroll_one", plain)
    monkeypatch.setattr(cli, "_enroll_hardened", hardened)
    return calls


def _enroll(path: Path, *argv: str) -> int:
    args = build_parser().parse_args(
        ["--config", str(path), "enroll", *argv, "--no-prompt", "--no-discover"]
    )
    return cli.cmd_enroll(args)


def test_enrolling_one_host_keeps_the_other_three(tmp_path: Path, stub_remote) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text(THREE_HOSTS, encoding="utf-8")

    assert _enroll(path, "dgx", "--hardened") == 0

    text = path.read_text(encoding="utf-8")
    assert set(hostsfile.entries(text)) == {"web", "db", "cache", "dgx"}
    for key in ("web", "db", "cache"):
        # A blank separator line may follow the last old block; the entry itself is
        # byte-identical.
        assert _block(text, key).rstrip("\n") == _block(THREE_HOSTS, key).rstrip("\n"), key
    # Everything before the hosts, and the comments, are untouched.
    assert text.startswith(THREE_HOSTS.split("hosts:")[0])
    assert "# the web tier" in text and "# trailing comment" in text
    assert "user: diag" in _block(text, "dgx")
    assert path.stat().st_mode & 0o777 == 0o600


def test_a_backup_is_written_and_only_five_are_kept(tmp_path: Path, stub_remote) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text(THREE_HOSTS, encoding="utf-8")
    assert _enroll(path, "dgx", "--hardened") == 0
    backups = list(tmp_path.glob("hosts.yaml.bak-*"))
    assert len(backups) == 1
    assert backups[0].read_text(encoding="utf-8") == THREE_HOSTS

    for _ in range(7):
        assert _enroll(path, "dgx", "--hardened") == 0
    assert len(list(tmp_path.glob("hosts.yaml.bak-*"))) == hostsfile.BACKUPS_KEPT


def test_reenrolling_a_host_keeps_its_log_sources_and_paths(tmp_path: Path, stub_remote) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text(THREE_HOSTS, encoding="utf-8")

    # `db` is reached by its key; its block is replaced, its log settings carried over.
    assert _enroll(path, "db") == 0

    alias, paths, sources = stub_remote["plain"][0]
    assert alias == "db"
    assert paths == ["/opt/db/logs/"]
    assert "pg" in sources
    block = _block(path.read_text(encoding="utf-8"), "db")
    assert "log_paths: [/opt/db/logs/]" in block
    assert '"/var/log/postgresql/"' in block
    assert set(hostsfile.entries(path.read_text(encoding="utf-8"))) == {"web", "db", "cache"}


def test_plain_reenrol_of_a_hardened_host_is_refused(tmp_path: Path, stub_remote) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text(THREE_HOSTS, encoding="utf-8")
    assert _enroll(path, "dgx", "--hardened") == 0
    before = path.read_text(encoding="utf-8")

    assert _enroll(path, "dgx") == 2
    assert stub_remote["plain"] == [], "the host was touched before the refusal"
    assert path.read_text(encoding="utf-8") == before

    # --replace is the explicit way through.
    assert _enroll(path, "dgx", "--replace") == 0
    assert "ssh_config_host: dgx" in path.read_text(encoding="utf-8")


def test_replace_keeps_the_old_whole_file_behaviour(tmp_path: Path, stub_remote) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text(THREE_HOSTS, encoding="utf-8")
    assert _enroll(path, "dgx", "--hardened", "--replace") == 0
    assert set(hostsfile.entries(path.read_text(encoding="utf-8"))) == {"dgx"}
    assert list(tmp_path.glob("hosts.yaml.bak-*")), "no backup before a --replace"


def test_no_file_yet_writes_a_fresh_one(tmp_path: Path, stub_remote) -> None:
    path = tmp_path / "new" / "hosts.yaml"
    assert _enroll(path, "web") == 0
    text = path.read_text(encoding="utf-8")
    assert "enroll <alias> --hardened" in text
    assert "provision" not in text
    assert set(hostsfile.entries(text)) == {"web"}


def test_a_name_that_belongs_to_another_host_is_refused(tmp_path: Path, stub_remote) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text(THREE_HOSTS, encoding="utf-8")
    assert _enroll(path, "dgx", "--name", "db") == 2
    assert path.read_text(encoding="utf-8") == THREE_HOSTS


def test_merge_into_a_file_with_no_hosts_section() -> None:
    res = hostsfile.merge("defaults:\n  production: false\n", [("a", None, ["  a:", "    x: 1"])])
    assert hostsfile.entries(res.text) == {"a": {"x": 1}}
    assert res.text.startswith("defaults:\n  production: false\n")


def test_merge_adds_before_a_following_top_level_key() -> None:
    text = "hosts:\n  a:\n    x: 1\n\n# about extras\nextras: 1\n"
    res = hostsfile.merge(text, [("b", None, ["  b:", "    y: 2"])])
    assert hostsfile.entries(res.text) == {"a": {"x": 1}, "b": {"y": 2}}
    assert res.text.endswith("# about extras\nextras: 1\n")
    assert res.kept == ["a"] and res.added == ["b"]


def test_atomic_write_leaves_no_temp_file(tmp_path: Path) -> None:
    path = tmp_path / "hosts.yaml"
    hostsfile.atomic_write(path, "hosts: {}\n")
    assert path.read_text(encoding="utf-8") == "hosts: {}\n"
    assert [p.name for p in tmp_path.iterdir()] == ["hosts.yaml"]


# --------------------------------------------------------------------------------------
# Item 2: sources the host's policy has but hosts.yaml lacks survive a re-enrolment
# --------------------------------------------------------------------------------------


def test_sources_only_on_the_host_are_kept(
    tmp_path: Path, stub_remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safereach import logsources

    monkeypatch.setattr(cli, "_host_policy_sources", REAL_POLICY_READ)

    def fake_hostlogs(ssh_argv, mode, params, *, sudo, timeout=60):
        assert mode == "policy"
        if not sudo:
            return 3, {"ok": False, "need_root": True}, ""
        return (
            0,
            {
                "ok": True,
                "log_sources": {
                    "pg": {"kind": "file", "dir": "/var/log/postgresql/", "glob": "*.log"},
                    "dev-deploy": {"kind": "file", "dir": "/opt/dev/state/", "glob": "*.log"},
                    "bad": {"kind": "file", "dir": "relative/", "glob": "*"},
                },
                "log_path_prefixes": ["/opt/dev/logs/"],
            },
            "",
        )

    monkeypatch.setattr(logsources, "run_hostlogs", fake_hostlogs)
    path = tmp_path / "hosts.yaml"
    path.write_text(THREE_HOSTS, encoding="utf-8")
    assert _enroll(path, "db") == 0

    _alias, paths, sources = stub_remote["plain"][0]
    assert set(sources) == {"pg", "dev-deploy"}, "the host-only source was dropped"
    assert paths == ["/opt/db/logs/", "/opt/dev/logs/"]
    block = _block(path.read_text(encoding="utf-8"), "db")
    assert "dev-deploy" in block and "/opt/dev/logs/" in block


def test_hostlogs_policy_reads_the_user_policy(tmp_path: Path) -> None:
    import json

    from safereach import logsources

    home = tmp_path / "home"
    conf = home / ".config" / "safereach-shim"
    conf.mkdir(parents=True)
    (conf / "config.json").write_text(
        json.dumps({"log_sources": {"a": {"kind": "journal", "unit": "x.service"}}}),
        encoding="utf-8",
    )
    # The real program over a "remote" that is just a local shell with HOME swapped.
    code, res, err = logsources.run_hostlogs(
        ["env", f"HOME={home}", "sh", "-c"], "policy", {}, sudo=False
    )
    assert code == 0, err
    assert res["log_sources"] == {"a": {"kind": "journal", "unit": "x.service"}}

    empty = tmp_path / "empty"
    empty.mkdir()
    code, res, _ = logsources.run_hostlogs(
        ["env", f"HOME={empty}", "sh", "-c"], "policy", {}, sudo=False
    )
    assert code == 0 and res["log_sources"] == {} and res["policy"] is None


def test_explicit_name_of_the_same_machine_replaces_it(tmp_path: Path, stub_remote) -> None:
    """Re-enrolling through another alias (another admin) with --name <its key>."""
    path = tmp_path / "hosts.yaml"
    path.write_text(
        THREE_HOSTS.replace("hostname: 10.0.0.5", "hostname: dgx.example"), encoding="utf-8"
    )
    assert _enroll(path, "dgx", "--hardened", "--name", "db") == 0
    text = path.read_text(encoding="utf-8")
    assert set(hostsfile.entries(text)) == {"web", "db", "cache"}
    assert "user: diag" in _block(text, "db")


def test_doctor_offline_accepts_a_host_with_no_key(tmp_path: Path) -> None:
    """A hand-written entry without `key:` (ssh-agent) crashed doctor before 0.5.3."""
    path = tmp_path / "hosts.yaml"
    path.write_text("hosts:\n  other:\n    hostname: 192.0.2.10\n    user: someone\n")
    path.chmod(0o600)
    args = build_parser().parse_args(["--config", str(path), "doctor", "--offline"])
    cli.cmd_doctor(args)  # must not raise
