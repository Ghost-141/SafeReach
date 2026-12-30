"""0.5.3 items 3, 4 and 4b: provision on ssh-config hosts, sudo passwords, plain cleanup.

The shell parts run for real against a throwaway HOME, as in test_enroll.py; the sudo
password plumbing is checked at the subprocess boundary, where a leak would happen.
"""

from __future__ import annotations

import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from safereach import cli, sudo
from safereach.cli import (
    ENROLL_SCRIPT,
    KEY_COMMENT,
    PLAIN_CLEANUP_SCRIPT,
    _strip_markers_sh,
    build_parser,
)

OTHER_KEYS = """\
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExistingLaptopKey me@laptop
command="/usr/bin/borg serve",restrict ssh-ed25519 AAAAC3NzaBorgKey borg@backup
"""

#: Fake sudo passwords, made per run so no password literal is committed.
FAKE_PW = secrets.token_urlsafe(12)
OTHER_PW = secrets.token_urlsafe(12)


@pytest.fixture(autouse=True)
def _no_held_passwords():
    yield
    sudo.forget_all()


# --------------------------------------------------------------------------------------
# Item 4: sudo password
# --------------------------------------------------------------------------------------


def test_password_goes_on_stdin_never_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    def fake_run(cmd, **kw):
        seen["cmd"], seen["input"] = cmd, kw["input"]
        return subprocess.CompletedProcess(
            cmd, 1, b"", f"bash: {FAKE_PW}: command not found".encode()
        )

    monkeypatch.setattr(sudo.subprocess, "run", fake_run)
    argv = ["ssh", "-o", "BatchMode=yes", "dgx"]
    sudo.set_password(argv, FAKE_PW)
    res = sudo.run(argv, "bash -s", "echo SCRIPT\n")

    assert seen["input"].startswith(FAKE_PW.encode() + b"\n" + sudo.MARK.encode() + b"\n")
    assert seen["input"].endswith(b"echo SCRIPT\n")
    assert FAKE_PW not in " ".join(seen["cmd"])
    assert "sudo -S -k -p ''" in seen["cmd"][-1]
    # Anything shown to the user is scrubbed, even if the host echoed it.
    assert FAKE_PW not in res.stderr and "********" in res.stderr


def test_without_a_password_it_is_plain_sudo_n(monkeypatch: pytest.MonkeyPatch) -> None:
    argv = ["ssh", "web"]
    assert sudo.remote(argv, "bash -s") == "sudo -n bash -s"
    assert sudo.stdin(argv, "x") == b"x"


def test_forget_all_zeroes_the_buffer() -> None:
    argv = ["ssh", "dgx"]
    sudo.set_password(argv, "secret")
    buf = sudo._PASSWORDS["dgx"]
    sudo.forget_all()
    assert bytes(buf) == b"\0" * 6 and not sudo.has_password(argv)


def _guard_only(argv: list[str]) -> str:
    """The remote command minus `sudo ...`, as if sudo had (or had not) read stdin."""
    line = sudo.remote(argv, "bash -s")
    prefix = "sudo -S -k -p '' "
    assert line.startswith(prefix)
    return line[len(prefix) :]


def test_guard_runs_the_script_when_sudo_took_the_password() -> None:
    argv = ["ssh", "dgx"]
    sudo.set_password(argv, "pw-line")
    # sudo consumed the first line; the guard then sees the marker.
    data = sudo.stdin(argv, "echo RAN\n").split(b"\n", 1)[1]
    proc = subprocess.run(["sh", "-c", _guard_only(argv)], input=data, capture_output=True)
    assert proc.returncode == 0 and proc.stdout == b"RAN\n"


def test_guard_never_runs_an_unread_password() -> None:
    argv = ["ssh", "dgx"]
    sudo.set_password(argv, "touch /tmp/never")
    # sudo did NOT read stdin: the password line reaches the guard first.
    proc = subprocess.run(
        ["sh", "-c", _guard_only(argv)], input=sudo.stdin(argv, "echo RAN\n"), capture_output=True
    )
    assert proc.returncode == sudo.GUARD_EXIT
    assert b"RAN" not in proc.stdout and b"touch" not in proc.stdout + proc.stderr


def _enroll_args(*extra: str):
    return build_parser().parse_args(["enroll", "dgx", "--hardened", *extra])


def test_password_from_stdin_is_verified_and_held(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sudo, "passwordless", lambda argv: False)
    checked: list[str] = []
    monkeypatch.setattr(sudo, "verify", lambda argv, pw: checked.append(pw) or True)
    assert cli._ensure_sudo("dgx", _enroll_args("--sudo-password-stdin"), [OTHER_PW])
    assert checked == [OTHER_PW]
    assert sudo.has_password([*cli.ssh_command(), "-o", "BatchMode=yes", "dgx"])


def test_no_prompt_keeps_failing_fast(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setattr(sudo, "passwordless", lambda argv: False)
    monkeypatch.setattr(sudo, "verify", lambda *a: pytest.fail("asked for a password"))
    assert not cli._ensure_sudo("dgx", _enroll_args("--no-prompt"), [])
    assert "--sudo-password-stdin" in capsys.readouterr().err


def test_wrong_password_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sudo, "passwordless", lambda argv: False)
    monkeypatch.setattr(sudo, "verify", lambda argv, pw: False)
    assert not cli._ensure_sudo("dgx", _enroll_args("--sudo-password-stdin"), ["nope"])
    assert not sudo._PASSWORDS


def test_passwordless_sudo_needs_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sudo, "passwordless", lambda argv: True)
    assert cli._ensure_sudo("dgx", _enroll_args("--no-prompt"), [])
    assert not sudo._PASSWORDS


# --------------------------------------------------------------------------------------
# Item 4b: a hardened enrolment removes the old plain-mode access
# --------------------------------------------------------------------------------------


@pytest.fixture
def plain_home(tmp_path: Path, shim_path: Path) -> Path:
    """A HOME that has been through a plain `enroll`."""
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "authorized_keys").write_text(OTHER_KEYS, encoding="utf-8")
    upload = tmp_path / "upload"
    upload.mkdir()
    shutil.copy(shim_path, upload / "safereach-shim")
    (upload / "config.json").write_text("{}", encoding="utf-8")
    authkey = (
        f'command="{home}/.local/bin/safereach-shim",no-pty,no-port-forwarding,'
        "no-agent-forwarding,no-X11-forwarding,no-user-rc "
        f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAADiagKey {KEY_COMMENT}"
    )
    _bash(
        home,
        ENROLL_SCRIPT.format(
            strip=_strip_markers_sh('"$HOME/.ssh/.ak.new"'), authkey=authkey, upload_dir=upload
        ),
    )
    assert KEY_COMMENT in (home / ".ssh" / "authorized_keys").read_text()
    return home


def _bash(home: Path, script: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["bash", "-s"],
        input=script,
        capture_output=True,
        text=True,
        env={"HOME": str(home), "PATH": f"/usr/bin:/bin:{Path(sys.executable).parent}"},
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc


def test_plain_cleanup_removes_only_our_line_and_shim(plain_home: Path) -> None:
    script = PLAIN_CLEANUP_SCRIPT.format(strip=_strip_markers_sh('"$HOME/.ssh/.ak.new"'))
    out = _bash(plain_home, script).stdout
    assert "PLAIN_KEYS=1" in out and "PLAIN_SHIM=removed" in out and "PLAIN_POLICY=removed" in out

    ak = plain_home / ".ssh" / "authorized_keys"
    assert ak.read_text() == OTHER_KEYS, "another key line changed"
    assert ak.stat().st_mode & 0o777 == 0o600
    assert not (plain_home / ".local" / "bin" / "safereach-shim").exists()
    assert not (plain_home / ".config" / "safereach-shim").exists()

    again = _bash(plain_home, script).stdout
    assert "PLAIN_KEYS=0" in again and "PLAIN_SHIM=absent" in again
    assert ak.read_text() == OTHER_KEYS


def test_remove_plain_access_reports(
    monkeypatch: pytest.MonkeyPatch, plain_home: Path, capsys: pytest.CaptureFixture
) -> None:
    real_run = subprocess.run

    def fake_run(cmd, **kw):
        return real_run(
            ["bash", "-s"],
            input=kw["input"],
            capture_output=True,
            text=True,
            env={"HOME": str(plain_home), "PATH": "/usr/bin:/bin"},
            check=False,
        )

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    assert cli._remove_plain_access("dgx", ["ssh", "dgx"])
    err = capsys.readouterr().err
    assert "removed the old plain-mode access" in err and "1 key line" in err


# --------------------------------------------------------------------------------------
# Item 3: provision on a host that comes from ~/.ssh/config
# --------------------------------------------------------------------------------------

SSH_CONFIG_HOST = "hosts:\n  dgx:\n    ssh_config_host: dgx\n    description: x\n"


def _provision(path: Path, *argv: str) -> int:
    args = build_parser().parse_args(["--config", str(path), "provision", *argv])
    return cli.cmd_provision(args)


def test_provision_plan_shows_the_real_address_and_diag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from safereach import discovery

    monkeypatch.setattr(
        discovery,
        "resolve_alias",
        lambda a: SimpleNamespace(hostname="10.9.8.7", port=22, user="imtiaz", status="ok"),
    )
    path = tmp_path / "hosts.yaml"
    path.write_text(SSH_CONFIG_HOST)
    assert _provision(path, "dgx", "--dry-run") == 0
    err = capsys.readouterr().err
    assert "imtiaz@10.9.8.7" in err and "'diag'" in err
    assert "None" not in err


def test_provision_refuses_what_it_cannot_resolve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from safereach import discovery

    monkeypatch.setattr(
        discovery,
        "resolve_alias",
        lambda a: SimpleNamespace(hostname=None, port=22, user=None, status="error"),
    )
    path = tmp_path / "hosts.yaml"
    path.write_text(SSH_CONFIG_HOST)
    assert _provision(path, "dgx", "--dry-run") == 2
    err = capsys.readouterr().err
    assert "could not resolve" in err
    assert "DIAG_USER=" not in err, "the script was rendered anyway"


def test_provision_never_makes_the_admin_the_diag_user(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    path = tmp_path / "hosts.yaml"
    path.write_text(
        f"hosts:\n  web:\n    hostname: 10.0.0.1\n    user: ops\n    key: {tmp_path / 'k'}\n"
    )
    (tmp_path / "k.pub").write_text("ssh-ed25519 AAAA test\n")
    assert _provision(path, "web", "--admin-user", "ops", "--dry-run") == 0
    err = capsys.readouterr().err
    assert 'DIAG_USER="diag"' in err and 'DIAG_USER="ops"' not in err

    assert _provision(path, "web", "--admin-user", "ops", "--diag-user", "ops", "--dry-run") == 2


def test_provision_of_an_ssh_config_host_goes_through_hardened_enroll(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safereach import discovery

    monkeypatch.setattr(
        discovery,
        "resolve_alias",
        lambda a: SimpleNamespace(hostname="10.9.8.7", port=22, user="imtiaz", status="ok"),
    )
    seen: dict = {}
    monkeypatch.setattr(cli, "cmd_enroll", lambda args: seen.setdefault("args", args) and 0)
    path = tmp_path / "hosts.yaml"
    path.write_text(SSH_CONFIG_HOST)
    assert _provision(path, "dgx", "--yes") == 0
    args = seen["args"]
    assert args.hosts == ["dgx"] and args.hardened and args.name == "dgx"
    assert args.diag_user == "diag" and args.config == str(path)


def test_password_is_read_before_any_ssh_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Found end to end: the passwordless probe's ssh swallowed the stdin password."""
    order: list[str] = []
    monkeypatch.setattr(
        "sys.stdin",
        SimpleNamespace(readline=lambda: order.append("read") or "pw\n", isatty=lambda: False),
    )

    def probe(argv):
        order.append("ssh")
        return False

    monkeypatch.setattr(sudo, "passwordless", probe)
    monkeypatch.setattr(sudo, "verify", lambda argv, pw: pw == "pw")

    class Reached(Exception):
        pass

    def stop(*a, **k):
        raise Reached

    monkeypatch.setattr(cli, "_host_python_ok", stop)  # the first ssh of an enrolment
    args = build_parser().parse_args(
        [
            "--config",
            "/nonexistent/h.yaml",
            "enroll",
            "dgx",
            "--hardened",
            "--no-prompt",
            "--sudo-password-stdin",
        ]
    )
    with pytest.raises(Reached):
        cli.cmd_enroll(args)
    assert order == ["read"], "stdin was not read first"


def test_passwordless_probe_does_not_inherit_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    def fake_run(cmd, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(sudo.subprocess, "run", fake_run)
    sudo.passwordless(["ssh", "dgx"])
    assert seen.get("stdin") is subprocess.DEVNULL


# --------------------------------------------------------------------------------------
# shim-update / doctor --fix on a root-owned shim whose sudo wants a password
# --------------------------------------------------------------------------------------


def _root_needs_sudo(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, version_after: str):
    from safereach.config import HostConfig, Settings

    shim = tmp_path / "shim"
    shim.write_bytes(b"#!/usr/bin/env python3\nSHIM\n")

    def first_call(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, b"ROOT_NEEDS_SUDO=1\nUPDATED=\n", b"")

    monkeypatch.setattr(cli.subprocess, "run", first_call)
    monkeypatch.setattr(cli, "_admin_ssh_argv", lambda h, a, args: ["ssh", "dgx-admin"])

    async def probe(settings, host):
        return version_after, 0

    monkeypatch.setattr(cli, "_probe_one", probe)
    host = HostConfig(alias="dgx", hostname="10.0.0.9", user="diag")
    return host, Settings(hosts={"dgx": host}), shim


def test_root_shim_is_installed_with_the_sudo_password(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import base64

    host, settings, shim = _root_needs_sudo(monkeypatch, tmp_path, "1e1bfc69aca4")
    monkeypatch.setattr(sudo, "verify", lambda argv, pw: pw == "pw")
    sent: dict = {}

    def root_run(argv, inner, body, timeout=None):
        sent["argv"], sent["body"] = argv, body
        return subprocess.CompletedProcess(argv, 0, "ROOT_UPDATED=1\n", "")

    monkeypatch.setattr(sudo, "run", root_run)
    args = build_parser().parse_args(["shim-update", "dgx", "--sudo-password-stdin"])
    args.stdin_password = ["pw"]
    ok, detail = cli._update_shim(host, settings, args, shim, "1e1bfc69aca4")
    assert ok, detail
    assert "root" in detail
    assert base64.b64encode(shim.read_bytes()).decode() in sent["body"]
    assert "pw" not in " ".join(sent["argv"])


def test_root_shim_without_a_way_to_ask_says_how(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    host, settings, shim = _root_needs_sudo(monkeypatch, tmp_path, "230f8a1d93ee")
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: False))
    monkeypatch.setattr(sudo, "run", lambda *a, **k: pytest.fail("ran without sudo"))
    args = build_parser().parse_args(["shim-update", "dgx"])
    args.stdin_password = []
    ok, detail = cli._update_shim(host, settings, args, shim, "1e1bfc69aca4")
    assert not ok
    assert "--sudo-password-stdin" in detail


def test_root_shim_script_installs_from_base64(tmp_path: Path) -> None:
    """The script itself, run locally with `install` pointed at a temp file."""
    import base64

    payload = b"#!/bin/sh\necho shim\n" * 50
    script = cli.ROOT_SHIM_SCRIPT.format(b64=base64.b64encode(payload).decode())
    script = script.replace("install -o root -g root -m 0755", "cp").replace(
        "/usr/local/bin/safereach-shim", str(tmp_path / "out")
    )
    proc = subprocess.run(["bash", "-s"], input=script, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert "ROOT_UPDATED=1" in proc.stdout
    assert (tmp_path / "out").read_bytes() == payload
