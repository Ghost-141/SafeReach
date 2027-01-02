"""End to end for 0.5.3: the setup and upgrade fixes, on a real host.

The path an operator actually took in the 0.5.2 rollout, run for real against the rig:
a hosts.yaml that already holds another host, a plain enrolment, a log source added with
`logs add` that hosts.yaml then loses, a hardened re-enrolment over the plain one, and a
second admin account whose sudo wants a password. Each step checks the thing that went
wrong live: the file kept its other hosts, the host-only source survived, the old
plain-mode access is gone, and the password went nowhere but sudo.

    SAFEREACH_E2E=1 uv run pytest tests/e2e/test_setup_upgrade.py -v
"""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e2e import rig  # noqa: E402
from safereach.config import load_command_spec  # noqa: E402
from safereach.versioning import fingerprint  # noqa: E402

#: This release's shim stamp. tests/test_fingerprints.py pins the literal; here it only
#: has to match what the rig's freshly built shim reports.
CUR_FP = fingerprint(load_command_spec())

pytestmark = pytest.mark.skipif(
    os.environ.get("SAFEREACH_E2E") != "1" or not rig.docker_available(),
    reason="set SAFEREACH_E2E=1 with Docker available to run the end-to-end suite",
)

# Made per run: the rig container is thrown away, and no password literal is committed.
SUDO_PASSWORD = secrets.token_urlsafe(18)
OPS2_ALIAS = "e2e-ops2"

OTHER_HOST = """\
# Hand-written fleet file. These comments and the other host must survive.

defaults:
  audit_log: ~/.local/state/safereach/audit.jsonl

hosts:
  # a host enrolled from somewhere else
  other-box:
    hostname: 192.0.2.10
    user: someone
    description: "kept by the merge"
"""

OTHER_BLOCK = """\
  # a host enrolled from somewhere else
  other-box:
    hostname: 192.0.2.10
    user: someone
    description: "kept by the merge"
"""


@pytest.fixture(scope="module")
def host(tmp_path_factory: pytest.TempPathFactory) -> rig.Host:
    home = tmp_path_factory.mktemp("e2e-upgrade-home")
    h = rig.up(home)
    # A second admin account whose sudo asks for a password, reachable by the same key.
    h.exec(
        "bash",
        "-c",
        "useradd -m -s /bin/bash ops2 "
        f"&& echo 'ops2:{SUDO_PASSWORD}' | chpasswd "
        "&& echo 'ops2 ALL=(ALL) ALL' > /etc/sudoers.d/ops2 && chmod 0440 /etc/sudoers.d/ops2 "
        "&& install -d -o ops2 -g ops2 -m 0700 /home/ops2/.ssh "
        "&& install -o ops2 -g ops2 -m 0600 /home/ops/.ssh/authorized_keys "
        "/home/ops2/.ssh/authorized_keys",
    )
    cfg = home / ".ssh" / "config"
    cfg.write_text(
        cfg.read_text()
        + textwrap.dedent(
            f"""\

            Host {OPS2_ALIAS}
                HostName 127.0.0.1
                Port {h.port}
                User ops2
                IdentityFile {h.admin_key}
                IdentitiesOnly yes
                UserKnownHostsFile {home / ".ssh" / "known_hosts"}
                StrictHostKeyChecking yes
            """
        )
    )
    hosts_yaml = home / ".config" / "safereach" / "hosts.yaml"
    hosts_yaml.parent.mkdir(parents=True, exist_ok=True)
    hosts_yaml.write_text(OTHER_HOST)
    hosts_yaml.chmod(0o600)
    yield h
    rig.down()


def _hosts_yaml(host: rig.Host) -> Path:
    return host.home / ".config" / "safereach" / "hosts.yaml"


def _safereach(host: rig.Host, *args: str, stdin: str | None = None) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "safereach", *args],
        env={**host.env, "COLUMNS": "400"},  # no line-wrapping inside asserted phrases
        input=stdin,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    return proc.returncode, proc.stdout + proc.stderr


def _key_blob(host: rig.Host) -> str:
    pub = host.home / ".config" / "safereach" / "keys" / "id_ed25519_safereach.pub"
    return pub.read_text().split()[1]


# --------------------------------------------------------------------------------------
# Items 1 and 9: a plain enrolment merges, and says what the account cannot read
# --------------------------------------------------------------------------------------


def test_plain_enrol_keeps_the_other_host(host: rig.Host) -> None:
    code, out = _safereach(host, "enroll", host.alias, "--no-prompt")
    assert code == 0, out
    text = _hosts_yaml(host).read_text()
    assert OTHER_BLOCK in text, "the other host was rewritten or dropped"
    assert text.startswith("# Hand-written fleet file.")
    assert f"ssh_config_host: {host.alias}" in text
    assert "1 kept (other-box)" in out
    assert list(_hosts_yaml(host).parent.glob("hosts.yaml.bak-*")), "no backup"
    # ops is not in the docker group, so the scan says so and names the safe fix.
    assert f"enroll {host.alias} --hardened" in out and "can't read Docker" in out
    assert "usermod" not in out


def test_plain_enrol_works(host: rig.Host) -> None:
    key = host.home / ".config" / "safereach" / "keys" / "id_ed25519_safereach"
    assert host.ssh("@ping", key=key).returncode == 0
    assert _key_blob(host) in host.exec("cat", "/home/ops/.ssh/authorized_keys")


# --------------------------------------------------------------------------------------
# A leftover root policy shadowing a plain enrolment (found live on synapse-sandbox)
# --------------------------------------------------------------------------------------


def test_leftover_root_policy_is_found_and_plain_enrol_refuses(host: rig.Host) -> None:
    code, out = _safereach(host, "logs", "add", host.alias, "shadowj=journal:shadow.service")
    assert code == 0, out
    code, out = _safereach(host, "logs", host.alias, "--check")
    assert "unknown to the host" not in out, out
    # What an old hardened attempt leaves behind: the shim reads this first.
    host.exec(
        "bash",
        "-c",
        "mkdir -p /etc/safereach && echo '{}' > /etc/safereach/config.json "
        "&& chmod 0644 /etc/safereach/config.json",
    )
    try:
        code, out = _safereach(host, "doctor")
        assert "does not know log source" in out, out
        code, out = _safereach(host, "logs", host.alias, "--check")
        assert code == 1, out
        assert "unknown to the host" in out and "leftover /etc/safereach/config.json" in out
        before = host.exec("cat", "/home/ops/.config/safereach-shim/config.json")
        code, out = _safereach(host, "enroll", host.alias, "--no-prompt")
        assert code != 0, out
        flat = " ".join(out.split())  # the advice is longer than one terminal line
        assert "reads it before the policy a plain enrolment writes" in flat
        assert "sudo rm /etc/safereach/config.json" in flat
        after = host.exec("cat", "/home/ops/.config/safereach-shim/config.json")
        assert before == after, "a refused enrolment must not touch the host"
    finally:
        host.exec("rm", "-f", "/etc/safereach/config.json")
    code, out = _safereach(host, "logs", "remove", host.alias, "shadowj")
    assert code == 0, out
    code, out = _safereach(host, "doctor")
    assert "does not know log source" not in out, out


# --------------------------------------------------------------------------------------
# Item 2: a source on the host but missing from hosts.yaml survives re-enrolment
# --------------------------------------------------------------------------------------


def test_logs_add_then_hosts_yaml_loses_it(host: rig.Host) -> None:
    code, out = _safereach(host, "logs", "add", host.alias, "appj=journal:app.service")
    assert code == 0, out
    assert "after a restart" in out
    assert "appj" in host.exec("cat", "/home/ops/.config/safereach-shim/config.json")
    # What happened live: hosts.yaml no longer has it, the host still does.
    path = _hosts_yaml(host)
    path.write_text(
        "".join(
            line
            for line in path.read_text().splitlines(keepends=True)
            if "appj" not in line and "log_sources:" not in line
        )
    )
    assert "appj" not in path.read_text()


# --------------------------------------------------------------------------------------
# Items 1, 2, 4b: hardened over plain
# --------------------------------------------------------------------------------------


def test_hardened_over_plain(host: rig.Host) -> None:
    code, out = _safereach(host, "enroll", host.alias, "--hardened", "--no-prompt")
    assert code == 0, out
    text = _hosts_yaml(host).read_text()

    # Item 1: merged, not replaced.
    assert OTHER_BLOCK in text
    assert "user: diag" in text and f"ssh_config_host: {host.alias}" not in text
    # Item 2: the source only the host knew about is kept, and said so.
    assert "keeping 1 log source(s) the host has but hosts.yaml does not: appj" in out
    assert "appj:" in text
    assert "appj" in host.exec("cat", "/etc/safereach/config.json")
    # Item 4b: the admin account's plain-mode access is gone, the rest is untouched.
    assert "removed the old plain-mode access" in out
    ak = host.exec("cat", "/home/ops/.ssh/authorized_keys")
    assert _key_blob(host) not in ak
    assert "e2e-admin" in ak, "the admin's own key line was removed"
    assert host.exec("ls", "-a", "/home/ops/.local/bin/", check=False).count("safereach") == 0
    assert host.ssh("true").returncode == 0, "the admin lost access"

    # And the one way in that is left works.
    key = host.home / ".config" / "safereach" / "keys" / "id_ed25519_safereach"
    assert host.ssh("@ping", user="diag", key=key).returncode == 0
    assert host.ssh("@ping", key=key).returncode != 0, "the plain-mode key still works"


def test_plain_reenrol_of_the_hardened_host_is_refused(host: rig.Host) -> None:
    before = _hosts_yaml(host).read_text()
    code, out = _safereach(host, "enroll", host.alias, "--no-prompt", "--no-discover")
    assert code == 2, out
    assert "would switch the agent to your own account" in out
    assert _hosts_yaml(host).read_text() == before
    # Nothing was reinstalled for ops either.
    assert _key_blob(host) not in host.exec("cat", "/home/ops/.ssh/authorized_keys")


def test_unenroll_plain_only_is_a_no_op_now(host: rig.Host) -> None:
    code, out = _safereach(
        host, "unenroll", host.alias, "--plain-only", "--yes", "--via", host.alias
    )
    assert code == 0, out
    assert "removed the old plain-mode access" not in out
    assert "user: diag" in _hosts_yaml(host).read_text()


def test_doctor_sees_the_hardened_host(host: rig.Host) -> None:
    code, out = _safereach(host, "doctor")
    assert f"{host.alias}" in out and f"reachable, shim {CUR_FP}" in out, out
    assert "other-box" in out  # still in the file, unreachable on purpose


# --------------------------------------------------------------------------------------
# Item 4: a sudo password, through stdin
# --------------------------------------------------------------------------------------


def test_password_sudo_without_a_way_to_ask_fails_fast(host: rig.Host) -> None:
    code, out = _safereach(
        host, "enroll", OPS2_ALIAS, "--hardened", "--no-prompt", "--name", host.alias
    )
    assert code == 1, out
    assert "sudo needs a password" in out and "--sudo-password-stdin" in out


def test_wrong_password_is_refused(host: rig.Host) -> None:
    code, out = _safereach(
        host,
        "enroll",
        OPS2_ALIAS,
        "--hardened",
        "--no-prompt",
        "--name",
        host.alias,
        "--sudo-password-stdin",
        stdin="not-the-password\n",
    )
    assert code == 1, out
    assert "sudo did not accept that password" in out
    assert "not-the-password" not in out


def test_hardened_reenrol_through_a_password_sudo_account(host: rig.Host) -> None:
    code, out = _safereach(
        host,
        "enroll",
        OPS2_ALIAS,
        "--hardened",
        "--no-prompt",
        "--name",
        host.alias,
        "--sudo-password-stdin",
        stdin=SUDO_PASSWORD + "\n",
    )
    assert code == 0, out
    assert SUDO_PASSWORD not in out
    assert f"replacing the existing entry {host.alias!r} (same machine)" in out
    text = _hosts_yaml(host).read_text()
    assert OTHER_BLOCK in text and "appj:" in text, "the re-enrolment lost something"
    # The root-only steps ran: the policy was rewritten and is still root:diag 0640.
    assert host.exec("stat", "-c", "%U:%G %a", "/etc/safereach/config.json").strip() == (
        "root:diag 640"
    )
    # The password never reached a log on the host: not sudo's, not the journal.
    logs = host.exec(
        "bash",
        "-c",
        "journalctl --no-pager 2>/dev/null; cat /var/log/auth.log 2>/dev/null",
        check=False,
    )
    assert "sudo" in logs, "the check is vacuous: sudo's own log line is missing"
    assert SUDO_PASSWORD not in logs
    assert SUDO_PASSWORD not in host.exec(
        "bash", "-c", "cat /home/ops2/.bash_history 2>/dev/null; true"
    )
    key = host.home / ".config" / "safereach" / "keys" / "id_ed25519_safereach"
    assert host.ssh("@ping", user="diag", key=key).returncode == 0


# --------------------------------------------------------------------------------------
# After `install`: which hosts are behind, and updating a root-owned shim through a
# sudo that wants a password
# --------------------------------------------------------------------------------------

OLD_FP = "230f8a1d93ee"  # 0.5.0–0.5.1


def _make_stale(host: rig.Host) -> None:
    """Make the hardened shim report 0.5.0's stamp, as a host an update never reached."""
    host.exec(
        "sed",
        "-i",
        f's/^SHIM_VERSION = "{CUR_FP}"/SHIM_VERSION = "{OLD_FP}"/',
        "/usr/local/bin/safereach-shim",
    )
    assert OLD_FP in host.exec("grep", "^SHIM_VERSION", "/usr/local/bin/safereach-shim")


def test_install_with_no_host_update_only_reports(host: rig.Host) -> None:
    _make_stale(host)
    code, out = _safereach(host, "install", "cursor", "--launcher", "script", "--no-host-update")
    assert code == 0, out
    assert "1 host(s) still run an older shim" in out, out
    assert f"{host.alias} ({OLD_FP} (0.5.0–0.5.1))" in out
    assert "safereach doctor --fix" in out
    assert "could not check: other-box" in out
    assert OLD_FP in host.exec("grep", "^SHIM_VERSION", "/usr/local/bin/safereach-shim")


def test_doctor_fix_without_a_way_to_ask_says_how(host: rig.Host) -> None:
    code, out = _safereach(host, "doctor", "--fix", "--via", OPS2_ALIAS)
    assert code == 1
    assert "--sudo-password-stdin" in out
    assert OLD_FP in host.exec("grep", "^SHIM_VERSION", "/usr/local/bin/safereach-shim")


def test_doctor_fix_updates_the_root_shim_with_a_password(host: rig.Host) -> None:
    code, out = _safereach(
        host,
        "doctor",
        "--fix",
        "--via",
        OPS2_ALIAS,
        "--sudo-password-stdin",
        stdin=SUDO_PASSWORD + "\n",
    )
    assert f"updated to {CUR_FP} (root), verified with the enrolled key" in out, out
    assert SUDO_PASSWORD not in out
    assert host.exec("stat", "-c", "%U:%G %a", "/usr/local/bin/safereach-shim").strip() == (
        "root:root 755"
    )
    logs = host.exec(
        "bash",
        "-c",
        "journalctl --no-pager 2>/dev/null; cat /var/log/auth.log 2>/dev/null",
        check=False,
    )
    assert SUDO_PASSWORD not in logs


def test_one_install_command_updates_a_stale_host(host: rig.Host) -> None:
    """The whole upgrade in one command: agents repointed, the stale host updated."""
    _make_stale(host)
    code, out = _safereach(
        host,
        "install",
        "cursor",
        "--launcher",
        "script",
        "--via",
        OPS2_ALIAS,
        "--sudo-password-stdin",
        stdin=SUDO_PASSWORD + "\n",
    )
    assert code == 0, out
    assert "Cursor:" in out
    assert "updating 1 host(s) on an older shim" in out
    assert f"updated to {CUR_FP} (root), verified with the enrolled key" in out
    assert SUDO_PASSWORD not in out
    assert CUR_FP in host.exec("grep", "^SHIM_VERSION", "/usr/local/bin/safereach-shim")


def test_install_without_a_way_to_ask_fails_and_says_how(host: rig.Host) -> None:
    _make_stale(host)
    code, out = _safereach(host, "install", "cursor", "--launcher", "script", "--via", OPS2_ALIAS)
    assert code == 1, out
    assert "--sudo-password-stdin" in out and "safereach doctor --fix" in out


def test_install_through_passwordless_sudo_needs_nothing(host: rig.Host) -> None:
    # The default route for this host is the `ops` account, whose sudo needs no password.
    code, out = _safereach(host, "install", "cursor", "--launcher", "script")
    assert code == 0, out
    assert f"updated to {CUR_FP} (root)" in out


def test_install_then_reports_every_reachable_host_current(host: rig.Host) -> None:
    code, out = _safereach(host, "install", "cursor", "--launcher", "script")
    assert code == 0, out
    assert f"up to date: {host.alias}" in out
    assert "older shim" not in out and "updating" not in out


# --------------------------------------------------------------------------------------
# Item 3: provision on an ssh-config host
# --------------------------------------------------------------------------------------


def test_provision_plan_for_an_ssh_config_host(host: rig.Host, tmp_path: Path) -> None:
    cfg = tmp_path / "hosts.yaml"
    cfg.write_text(f"hosts:\n  viacfg:\n    ssh_config_host: {host.alias}\n")
    cfg.chmod(0o600)
    code, out = _safereach(host, "--config", str(cfg), "provision", "viacfg", "--dry-run")
    assert code == 0, out
    assert f"{rig.ADMIN}@127.0.0.1:{host.port}" in out
    assert "'diag'" in out and "None" not in out


# --------------------------------------------------------------------------------------
# 0.7.0: `setup` is the whole first install. Last, because it enrols the host afresh.
# --------------------------------------------------------------------------------------


def test_setup_is_the_whole_first_install(host: rig.Host) -> None:
    """One command, no hosts.yaml: the server is found, enrolled, and an agent registered."""
    (host.home / ".cursor").mkdir(exist_ok=True)
    fresh = host.home / "fresh.yaml"
    # No `claude` or `code` on PATH: `code --add-mcp` would reach the developer's own VS Code.
    env = {**host.env, "COLUMNS": "400", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
    cmd = [sys.executable, "-m", "safereach", "--config", str(fresh), "setup"]
    opts = {"env": env, "capture_output": True, "text": True, "timeout": 600, "check": False}

    first = subprocess.run([*cmd, host.alias, "--hardened"], stdin=subprocess.DEVNULL, **opts)
    out = first.stdout + first.stderr
    assert first.returncode == 0, out
    assert "is set up. Last step: quit and reopen your agents" in out
    assert (
        f"ssh_config_host: {host.alias}" in fresh.read_text() or "user: diag" in fresh.read_text()
    )
    assert str(fresh) in (host.home / ".cursor" / "mcp.json").read_text()
    assert f"every host runs shim {CUR_FP}" in out

    before = fresh.read_text()
    again = subprocess.run(cmd, stdin=subprocess.DEVNULL, **opts)
    assert again.returncode == 0, again.stdout + again.stderr
    assert "1 server(s) already set up" in again.stderr
    assert fresh.read_text() == before
