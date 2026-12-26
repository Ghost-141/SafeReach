"""Install, upgrade and uninstall on configs people have touched (0.5.6).

Every case here was reproduced against 0.5.5 first: a config left unparseable, a user's
settings dropped, a registration lost, or a result reported that was not true.
"""

from __future__ import annotations

import json
import subprocess
import tomllib
from pathlib import Path

import pytest

from safereach import __version__, cli, invocation
from safereach.install import adapters as ad
from safereach.install import textedit as te

NEW = ad.ServerSpec("uvx", ["safereach@9.9.9"])
OLD_ENTRY = {"command": "uvx", "args": ["safereach@0.5.4"]}
NEW_ENTRY = {"command": "uvx", "args": ["safereach@9.9.9"]}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(ad, "_home", lambda: tmp_path)
    monkeypatch.setattr(ad.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(ad, "desktop_running", lambda: False)
    monkeypatch.setattr(ad, "server_processes", lambda: [])
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setattr(cli, "_check_hosts_after_install", lambda args: 0)
    return tmp_path


# --------------------------------------------------------------------------------------
# Codex (TOML)
# --------------------------------------------------------------------------------------

BODY = 'command = "uvx"\nargs = ["safereach@0.5.4"]\n'
OTHER = '\n# about other\n[mcp_servers.other]\ncommand = "x"\n'


def _toml(tmp_path: Path, text: str, remove: bool = False, spec: ad.ServerSpec = NEW):
    path = tmp_path / "config.toml"
    path.write_bytes(text.encode())
    result = ad.apply_toml(path, "mcp_servers", spec, remove)
    out = path.read_bytes().decode()
    return result, out, tomllib.loads(out).get("mcp_servers", {})


@pytest.mark.parametrize(
    "header",
    [
        "[mcp_servers.safereach]",
        "[mcp_servers.safereach]   # my note",
        '[mcp_servers."safereach"]',
        "[mcp_servers.'safereach']",
        "[ mcp_servers . safereach ]",
        "  [mcp_servers.safereach]",
    ],
)
def test_toml_every_spelling_of_the_header_is_updated_in_place(tmp_path: Path, header: str) -> None:
    result, out, servers = _toml(tmp_path, f"{header}\n{BODY}{OTHER}")
    assert result == "updated"
    assert servers == {"safereach": NEW_ENTRY, "other": {"command": "x"}}
    assert header in out and "# about other" in out


def test_toml_update_keeps_the_users_keys_and_subtables(tmp_path: Path) -> None:
    text = (
        "[mcp_servers.safereach]\n# slow link\nstartup_timeout_sec = 60\nenabled = false\n"
        f'{BODY}\n[mcp_servers.safereach.env]\nA = "1"\n{OTHER}'
    )
    _, out, servers = _toml(tmp_path, text)
    assert servers["safereach"] == {
        **NEW_ENTRY,
        "startup_timeout_sec": 60,
        "enabled": False,
        "env": {"A": "1"},
    }
    assert out == text.replace("0.5.4", "9.9.9"), "nothing but the version changes"


def test_toml_remove_takes_the_subtables_too(tmp_path: Path) -> None:
    text = f'[mcp_servers.safereach]\n{BODY}\n[mcp_servers.safereach.env]\nA = "1"\n{OTHER}'
    result, out, servers = _toml(tmp_path, text, remove=True)
    assert result == "removed"
    assert servers == {"other": {"command": "x"}}
    assert "# about other" in out


def test_toml_multiline_args_crlf_and_backslashes(tmp_path: Path) -> None:
    text = (
        '[mcp_servers.safereach]\ncommand = "uvx"\nargs = [\n  "safereach@0.5.4", # pin\n]\n'
    ).replace("\n", "\r\n")
    spec = ad.ServerSpec(r"C:\Users\new\uvx.exe", ["safereach@9.9.9"])
    _, out, servers = _toml(tmp_path, text, spec=spec)
    assert servers["safereach"] == spec.as_dict()
    assert "\n" not in out.replace("\r\n", ""), "line endings stay CRLF"


def test_toml_header_text_inside_a_string_is_not_a_header(tmp_path: Path) -> None:
    text = f'note = """\n[mcp_servers.safereach]\n"""\n{OTHER}'
    path = tmp_path / "config.toml"
    path.write_text(text)
    try:
        ad.apply_toml(path, "mcp_servers", NEW)
    except RuntimeError:
        assert path.read_text() == text
    else:
        data = tomllib.loads(path.read_text())
        assert data["note"] == "[mcp_servers.safereach]\n"
        assert data["mcp_servers"]["safereach"] == NEW_ENTRY


@pytest.mark.parametrize(
    "text",
    [
        'mcp_servers = { other = { command = "x" } }\n',
        '[mcp_servers]\nsafereach = { command = "uvx", args = ["safereach@0.5.4"] }\n',
    ],
)
def test_toml_inline_layout_is_refused_untouched_with_the_command(
    tmp_path: Path, text: str
) -> None:
    path = tmp_path / "config.toml"
    path.write_text(text)
    with pytest.raises(RuntimeError, match=r"Nothing was changed.*uvx safereach@9\.9\.9"):
        ad.apply_toml(path, "mcp_servers", NEW)
    assert path.read_text() == text
    assert list(tmp_path.iterdir()) == [path], "no backup for a change that was not made"


@pytest.mark.parametrize("text", ["", 'model = "gpt-5"', "[mcp_servers]\n"])
def test_toml_first_server_in_the_file(tmp_path: Path, text: str) -> None:
    result, out, servers = _toml(tmp_path, text)
    assert result == "added" and servers == {"safereach": NEW_ENTRY}
    assert out.startswith(text)
    assert _toml(tmp_path, out, remove=True)[2] == {}


def test_toml_invalid_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text("a = = 1\n")
    with pytest.raises(RuntimeError, match="not valid TOML"):
        ad.apply_toml(path, "mcp_servers", NEW)
    assert path.read_text() == "a = = 1\n"


# --------------------------------------------------------------------------------------
# JSON, with and without comments
# --------------------------------------------------------------------------------------

ZED = """\
// Zed settings
{
  "theme": "One Dark", // dark, always
  "url": "https://example.com/a,}",
  /* servers */
  "context_servers": {
    "other": { "command": "x" },
  },
}
"""


def test_zed_comments_survive_add_update_and_remove(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text(ZED)

    def zed(spec: ad.ServerSpec, remove: bool = False) -> str:
        return ad.apply_json(path, "context_servers", spec, remove, comments=True)

    assert zed(ad.ServerSpec("uvx", ["safereach@0.5.4"])) == "added"
    assert zed(NEW) == "updated"
    assert zed(NEW) == "already up to date"
    text = path.read_text()
    assert te.parse_json(text, comments=True)["context_servers"] == {
        "safereach": NEW_ENTRY,
        "other": {"command": "x"},
    }
    for kept in ("// Zed settings", "// dark, always", "/* servers */", "https://example.com/a,}"):
        assert kept in text
    assert zed(NEW, remove=True) == "removed"
    assert path.read_text() == ZED, "removal gives back exactly the original file"


def test_comments_are_refused_where_the_agent_would_refuse_them(tmp_path: Path) -> None:
    path = tmp_path / "mcp.json"
    path.write_text('{\n  // note\n  "mcpServers": {}\n}\n')
    with pytest.raises(RuntimeError, match="not valid JSON"):
        ad.apply_json(path, "mcpServers", NEW)


def test_json_update_keeps_the_users_keys_and_the_formatting(tmp_path: Path) -> None:
    entry = {**OLD_ENTRY, "env": {"SSH_AUTH_SOCK": "/x"}, "alwaysAllow": ["read_logs"]}
    text = json.dumps({"näme": "é", "mcpServers": {"safereach": entry}}, indent=4)
    text = text.replace("\\u00e9", "é").replace("\\u00e4", "ä")
    path = tmp_path / "mcp.json"
    path.write_text(text, encoding="utf-8")
    assert ad.apply_json(path, "mcpServers", NEW) == "updated"
    assert path.read_text(encoding="utf-8") == text.replace("0.5.4", "9.9.9")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "{}",
        '{"a":1}',
        '{"mcpServers":{}}',
        '{"mcpServers":{"o":{"command":"x"}},"z":[1,{"a":"}"}]}',
        '{\n\t"mcpServers": {\n\t\t"o": {"command": "x"}\n\t}\n}\n',
        '{"mcpServers":{"safereach":{"command":"old"}}}',
        '{"mcpServers":{"a":{},"safereach":{"command":"old"},"b":{}}}',
        '{"mcpServers":{"a":{},"safereach":{"command":"old"}}}',
        '{"mcpServers":{"a":{},"safereach":{"command":"old"},},}',
        '{"mcpServers":{"a":{} /*,*/, // ,\n"safereach":{"command":"old"} /*x*/ , /*y*/ }}',
    ],
)
def test_json_every_layout_round_trips(text: str) -> None:
    before = te.parse_json(text, comments=True)
    others = {k: v for k, v in before.get("mcpServers", {}).items() if k != "safereach"}
    added = te.edit_json(text, "mcpServers", "safereach", NEW_ENTRY, comments=True)
    data = te.parse_json(added, comments=True)
    assert data["mcpServers"] == {**others, "safereach": NEW_ENTRY}
    removed = te.parse_json(
        te.edit_json(added, "mcpServers", "safereach", None, comments=True), comments=True
    )
    assert removed == {**before, "mcpServers": others}


def test_an_edit_that_would_change_anything_else_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(te, "_insert", lambda text, *a: "{}")
    with pytest.raises(te.CannotEdit):
        te.edit_json('{"a": 1}', "mcpServers", "safereach", NEW_ENTRY)


# --------------------------------------------------------------------------------------
# How files are written
# --------------------------------------------------------------------------------------


def test_backups_are_distinct_and_only_ours_are_pruned(tmp_path: Path) -> None:
    path = tmp_path / "mcp.json"
    path.write_text("{}")
    mine = tmp_path / "mcp.json.bak-before-holiday"
    mine.write_text("keep")
    old = tmp_path / "mcp.json.bak-20200101-000000"
    old.write_text("{}")
    for i in range(12):
        ad.apply_json(path, "mcpServers", ad.ServerSpec("uvx", [f"safereach@{i}"]))
    kept = [p for p in tmp_path.glob("mcp.json.bak-*") if p != mine]
    assert len(kept) == ad.BACKUPS_KEPT
    assert mine.exists() and not old.exists()
    assert any("safereach@10" in p.read_text() for p in kept), "the newest backup is kept"


def test_a_symlinked_config_stays_a_symlink_and_keeps_its_mode(tmp_path: Path) -> None:
    real = tmp_path / "dotfiles" / "mcp.json"
    real.parent.mkdir()
    real.write_text("{}")
    real.chmod(0o640)
    link = tmp_path / "mcp.json"
    link.symlink_to(real)
    ad.apply_json(link, "mcpServers", NEW)
    assert link.is_symlink()
    assert "safereach" in real.read_text()
    assert real.stat().st_mode & 0o777 == 0o640


# --------------------------------------------------------------------------------------
# Claude Code
# --------------------------------------------------------------------------------------


class FakeClaude:
    """`claude mcp add|add-json|remove` on ~/.claude.json, failing on request."""

    def __init__(self, path: Path, fail: tuple[str, ...] = ()) -> None:
        self.path, self.fail, self.calls = path, fail, []

    def __call__(self, cmd, **_kw):
        verb = cmd[2]
        self.calls.append(verb)
        if verb in self.fail:
            return subprocess.CompletedProcess(cmd, 1, "", "boom")
        data = json.loads(self.path.read_text()) if self.path.exists() else {}
        servers = data.setdefault("mcpServers", {})
        if verb == "remove":
            servers.pop("safereach", None)
        elif verb == "add-json":
            servers["safereach"] = json.loads(cmd[4])
        else:
            tail = cmd[cmd.index("--") + 1 :]
            servers["safereach"] = {
                "type": "stdio",
                "command": tail[0],
                "args": tail[1:],
                "env": {},
            }
        self.path.write_text(json.dumps(data))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    @property
    def entry(self):
        return json.loads(self.path.read_text())["mcpServers"].get("safereach")


def _claude(home: Path, monkeypatch, entry: dict | None, fail: tuple[str, ...] = ()) -> FakeClaude:
    fake = FakeClaude(home / ".claude.json", fail)
    fake.path.write_text(json.dumps({"mcpServers": {"safereach": entry} if entry else {}}))
    monkeypatch.setattr(ad.subprocess, "run", fake)
    return fake


def test_claude_code_failed_add_puts_the_old_registration_back(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _claude(home, monkeypatch, OLD_ENTRY, fail=("add",))
    result = ad.apply_command(ad.ADAPTERS["claude-code"], NEW)
    assert result.startswith("failed: boom") and "put back" in result
    assert fake.entry == OLD_ENTRY


def test_claude_code_says_when_it_cannot_put_it_back_without_leaking_env(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry = {**OLD_ENTRY, "env": {"TOKEN": "s3cret"}}
    _claude(home, monkeypatch, entry, fail=("add", "add-json"))
    result = ad.apply_command(ad.ADAPTERS["claude-code"], NEW)
    assert result.startswith("failed") and "claude mcp add safereach" in result
    assert "s3cret" not in result


def test_claude_code_keeps_the_users_env(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _claude(home, monkeypatch, {"type": "stdio", **OLD_ENTRY, "env": {"A": "1"}})
    assert ad.apply_command(ad.ADAPTERS["claude-code"], NEW) == "registered"
    assert fake.entry == {"type": "stdio", **NEW_ENTRY, "env": {"A": "1"}}


def test_claude_code_is_left_alone_when_current(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _claude(home, monkeypatch, {"type": "stdio", **NEW_ENTRY, "env": {}})
    assert ad.apply_command(ad.ADAPTERS["claude-code"], NEW) == "already up to date"
    assert fake.calls == []


def test_claude_config_dir_is_where_the_entry_is_read_from(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom = home / "cc"
    custom.mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(custom))
    (custom / ".claude.json").write_text(json.dumps({"mcpServers": {"safereach": NEW_ENTRY}}))
    assert ad.read_registration(ad.ADAPTERS["claude-code"]).version == "9.9.9"


# --------------------------------------------------------------------------------------
# VS Code
# --------------------------------------------------------------------------------------


def test_vscode_uninstall_removes_the_entry(home: Path, capsys: pytest.CaptureFixture) -> None:
    path = home / "Library/Application Support/Code/User/mcp.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"servers": {"safereach": OLD_ENTRY, "o": {}}, "inputs": []}))
    args = cli.build_parser().parse_args(["uninstall", "vscode"])
    assert cli.cmd_install(args) == 0
    assert json.loads(path.read_text()) == {"servers": {"o": {}}, "inputs": []}
    assert "VS Code / Copilot: removed" in capsys.readouterr().err

    assert cli.cmd_install(args) == 0
    err = " ".join(capsys.readouterr().err.split())
    assert "not present" in err and "ok VS Code" not in err


# --------------------------------------------------------------------------------------
# The command itself
# --------------------------------------------------------------------------------------


def _install(*argv: str) -> int:
    return cli.cmd_install(cli.build_parser().parse_args(["install", *argv]))


def test_an_older_release_does_not_move_agents_back(
    home: Path, capsys: pytest.CaptureFixture
) -> None:
    path = home / ".cursor/mcp.json"
    path.parent.mkdir()
    text = json.dumps({"mcpServers": {"safereach": NEW_ENTRY}})
    path.write_text(text)
    assert _install("cursor", "--launcher", "uvx") == 1
    err = " ".join(capsys.readouterr().err.split())
    assert "already on 9.9.9, newer than this" in err and "--force" in err
    assert path.read_text() == text

    assert _install("cursor", "--launcher", "uvx", "--force") == 0
    assert f"safereach@{__version__}" in path.read_text()


@pytest.mark.parametrize(
    ("found", "than", "newer"),
    [("0.5.10", "0.5.9", True), ("0.5.5", "0.5.5", False), (None, "1.0.0", False)],
)
def test_is_newer(found: str | None, than: str, newer: bool) -> None:
    assert ad.is_newer(found, than) is newer


@pytest.mark.parametrize("text", ["hosts: [\n", "hosts:\n  a: {bogus: 1}\n", "hosts: 3\n"])
def test_install_reports_a_broken_hosts_file(
    tmp_path: Path, capsys: pytest.CaptureFixture, text: str
) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text(text)
    args = cli.build_parser().parse_args(["--config", str(path), "install"])
    assert cli._check_hosts_after_install(args) == 1
    assert "hosts.yaml could not be read" in capsys.readouterr().err


def test_script_launcher_never_registers_uvs_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cached = tmp_path / "uv/archive-v0/abc/bin"
    lasting = tmp_path / "bin"
    for d in (cached, lasting):
        d.mkdir(parents=True)
        (d / "safereach").write_text("#!/bin/sh\n")
        (d / "safereach").chmod(0o755)
    monkeypatch.setattr(ad.sys, "prefix", str(cached.parent))
    monkeypatch.setenv("PATH", f"{cached}:{lasting}")
    assert ad.resolve_command("script").command == str(lasting / "safereach")

    monkeypatch.setenv("PATH", str(cached))
    with pytest.raises(RuntimeError, match="uv tool install safereach==1.2.3"):
        ad.resolve_command("script", version="1.2.3")


def test_printed_commands_run_for_uvx_users(monkeypatch: pytest.MonkeyPatch) -> None:
    text = "run `safereach doctor --fix`, not uvx safereach@latest install; safereach servers run"
    monkeypatch.setattr(invocation, "is_ephemeral", lambda: False)
    assert invocation.runnable(text) == text
    monkeypatch.setattr(invocation, "is_ephemeral", lambda: True)
    assert invocation.runnable(text) == text.replace(
        "`safereach doctor", f"`uvx safereach@{__version__} doctor"
    )


def test_every_subcommand_is_rewritten(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(invocation, "is_ephemeral", lambda: True)
    parser = cli.build_parser()
    names = next(a.choices for a in parser._actions if hasattr(a, "choices") and a.choices)
    missed = [n for n in names if "uvx" not in invocation.runnable(f"safereach {n}")]
    assert missed == []
