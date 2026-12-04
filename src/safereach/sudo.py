"""Running enrolment steps under sudo on a host that wants a password (0.5.3 item 4).

`enroll --hardened` used `sudo -n` everywhere, so a host whose sudo asks for a password
failed with "sudo: a password is required" and no way to type it. Now the password is
asked for once per host, locally, and sent on the ssh session's **stdin** — never in
argv, a log line, or hosts.yaml — to ``sudo -S``.

The one trap with ``sudo -S`` is a password sudo did NOT read (no prompt was needed after
all): the next program on stdin would then read it as input — a shell would run it as a
command and print it in "command not found". So the remote side is wrapped: after sudo,
a guard reads one line and continues only if it is a fixed marker. Stdin is
``password, marker, payload``; if sudo took the password the guard sees the marker, and
if it did not, the guard sees the password and exits 97 without echoing or running it.
``-k`` makes sudo ignore cached credentials, so it always reads the line it is given.
"""

from __future__ import annotations

import shlex
import subprocess

__all__ = [
    "GUARD_EXIT",
    "forget_all",
    "has_password",
    "passwordless",
    "remote",
    "run",
    "scrub",
    "set_password",
    "stdin",
    "verify",
]

MARK = "__safereach_sudo_ok__"
#: What the guard exits with when sudo left the password unread.
GUARD_EXIT = 97

#: Per ssh target (the last ssh argument: an alias or user@host). Bytearrays, so they
#: can be overwritten when the run ends.
_PASSWORDS: dict[str, bytearray] = {}


def _target(ssh_argv: list[str]) -> str:
    return ssh_argv[-1]


def set_password(ssh_argv: list[str], password: str) -> None:
    _PASSWORDS[_target(ssh_argv)] = bytearray(password.encode("utf-8"))


def has_password(ssh_argv: list[str]) -> bool:
    return _target(ssh_argv) in _PASSWORDS


def forget_all() -> None:
    """Overwrite every held password, then drop them."""
    for buf in _PASSWORDS.values():
        for i in range(len(buf)):
            buf[i] = 0
    _PASSWORDS.clear()


def remote(ssh_argv: list[str], inner: str) -> str:
    """The remote command line that runs ``inner`` as root on this target."""
    if not has_password(ssh_argv):
        return f"sudo -n {inner}"
    guard = f'IFS= read -r m; [ "$m" = {MARK} ] || exit {GUARD_EXIT}; exec {inner}'
    return f"sudo -S -k -p '' bash -c {shlex.quote(guard)}"


def stdin(ssh_argv: list[str], body: str | bytes) -> bytes:
    """What goes on the session's stdin for :func:`remote`: password, marker, body."""
    data = body.encode("utf-8") if isinstance(body, str) else body
    pw = _PASSWORDS.get(_target(ssh_argv))
    if pw is None:
        return data
    return bytes(pw) + b"\n" + MARK.encode("ascii") + b"\n" + data


def scrub(text: str) -> str:
    """Mask any held password in text about to be shown or logged."""
    for pw in _PASSWORDS.values():
        if pw:
            text = text.replace(pw.decode("utf-8", "replace"), "********")
    return text


def run(
    ssh_argv: list[str], inner: str, body: str | bytes, timeout: float | None = None
) -> subprocess.CompletedProcess[str]:
    """Run ``inner`` under sudo over ``ssh_argv`` with ``body`` on its stdin; text out."""
    proc = subprocess.run(
        [*ssh_argv, remote(ssh_argv, inner)],
        input=stdin(ssh_argv, body),
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    out = scrub(_text(proc.stdout))
    err = scrub(_text(proc.stderr))
    return subprocess.CompletedProcess(proc.args, proc.returncode, out, err)


def _text(data: bytes | str | None) -> str:
    if data is None:
        return ""
    return data.decode("utf-8", "replace") if isinstance(data, bytes) else data


def passwordless(ssh_argv: list[str]) -> bool:
    """Whether ``sudo -n true`` works for the account ``ssh_argv`` reaches."""
    # stdin closed: an ssh client forwards its stdin to the remote side, and this one
    # would otherwise swallow a password waiting there for --sudo-password-stdin.
    proc = subprocess.run(
        [*ssh_argv, "sudo -n true"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    return proc.returncode == 0


def verify(ssh_argv: list[str], password: str) -> bool:
    """Whether sudo accepts ``password`` on this target. Nothing runs but ``true``."""
    proc = subprocess.run(
        [*ssh_argv, "sudo -S -k -p '' true"],
        input=password.encode("utf-8") + b"\n",
        capture_output=True,
        check=False,
        timeout=60,
    )
    return proc.returncode == 0
