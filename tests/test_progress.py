"""A step that waits says so and keeps moving; nothing of it leaks into a pipe or a prompt."""

from __future__ import annotations

import os
import pty
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from safereach.console import _clock, console

REPO = Path(__file__).resolve().parents[1]
CLEAR = "\r\x1b[2K"


def _script(body: str) -> list[str]:
    return [sys.executable, "-c", "import time\nfrom safereach.console import console\n" + body]


def _env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("SAFEREACH_NO_TTY", "COLUMNS")}
    return {**env, "PYTHONPATH": str(REPO / "src"), "TERM": "xterm", "COLUMNS": "60", **extra}


def _on_a_terminal(body: str, **extra: str) -> str:
    """What a real terminal receives on stderr while ``body`` runs."""
    ours, theirs = pty.openpty()
    proc = subprocess.Popen(
        _script(body), stdin=subprocess.DEVNULL, stdout=theirs, stderr=theirs, env=_env(**extra)
    )
    os.close(theirs)
    out = b""
    while True:
        try:
            chunk = os.read(ours, 4096)
        except OSError:  # Linux reports the far end closing as EIO
            break
        if not chunk:
            break
        out += chunk
    os.close(ours)
    assert proc.wait(timeout=30) == 0, out
    return out.decode()


def test_a_wait_moves_and_then_says_how_long_it_took() -> None:
    out = _on_a_terminal("console.busy('web: uploading')\ntime.sleep(1.3)\nconsole.print('ok')")
    frames = re.findall(r"\x1b\[2K (\S) web: uploading…  (\d+)s", out)
    assert len({mark for mark, _ in frames}) > 3, "the mark must move"
    assert {"0", "1"} <= {seconds for _, seconds in frames}, "the clock must run"
    assert out.replace("\r\n", "\n").endswith(f"{CLEAR}   web: uploading… (1s)\nok\n")


def test_a_count_shows_how_many_are_done() -> None:
    out = _on_a_terminal(
        "console.busy('Connecting', total=3, keep=False)\ntime.sleep(.2)\n"
        "console.tick()\nconsole.tick()\ntime.sleep(.3)\nconsole.print('done')"
    )
    assert "Connecting… 0/3" in out and "Connecting… 2/3" in out
    assert out.replace("\r\n", "\n").endswith(f"{CLEAR}done\n"), "keep=False leaves no line"


def test_a_long_line_never_wraps() -> None:
    out = _on_a_terminal("console.busy('x' * 300, keep=False)\ntime.sleep(.2)\nconsole.settle()")
    frames = [f for f in out.split(CLEAR) if f.strip()]
    assert frames and all(len(f) <= 60 for f in frames)


def test_a_question_is_not_drawn_over() -> None:
    out = _on_a_terminal(
        "from safereach import cli\nconsole.busy('web: checking')\ntime.sleep(.2)\n"
        "cli._ask('Name? ')\ntime.sleep(.4)"
    )
    assert out.count("web: checking") > 1
    assert "web: checking" not in out.split("Name? ")[1]


@pytest.mark.parametrize("term", ["dumb", "xterm"])
def test_without_a_capable_terminal_it_is_one_plain_line(term: str) -> None:
    body = "console.busy('web: uploading')\ntime.sleep(.3)\nconsole.busy('b', keep=False)\n"
    if term == "dumb":
        err = _on_a_terminal(body, TERM="dumb").replace("\r\n", "\n")
    else:
        proc = subprocess.run(_script(body), capture_output=True, text=True, env=_env(), check=True)
        assert proc.stdout == ""
        err = proc.stderr
    assert err == "   web: uploading…\n"


def test_nothing_is_left_running_after_a_step_ends() -> None:
    before = threading.active_count()
    console.busy("one")
    console.busy("two")
    console.settle()
    console.settle()
    assert threading.active_count() == before


def test_clock() -> None:
    assert [_clock(s) for s in (0.4, 59.9, 60, 164.2)] == ["0s", "59s", "1m 00s", "2m 44s"]


@pytest.mark.parametrize("batch", [True, False])
def test_ssh_that_may_ask_for_a_password_is_not_drawn_over(
    monkeypatch: pytest.MonkeyPatch, batch: bool
) -> None:
    from safereach import cli

    drawn: list[str] = []
    monkeypatch.setattr(cli, "busy", lambda text, **k: drawn.append(text))
    fake = subprocess.CompletedProcess([], 0, "SAFEREACH_PYTHON=3.9.1\n", "")
    monkeypatch.setattr(cli.subprocess, "run", lambda *a, **k: fake)
    argv = ["ssh", *(["-o", "BatchMode=yes"] if batch else []), "h"]
    assert cli._host_python_ok("h", argv) is True
    assert bool(drawn) is batch
