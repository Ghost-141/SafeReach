"""What the MCP server records and advertises: every refused or failed attempt leaves a line,
and every tool tells the client it cannot change a server."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from safereach import server
from safereach.audit import AuditLog
from safereach.config import HostConfig, Settings
from safereach.ssh import ExecResult, SSHError

FP = "f" * 12


class Rig:
    """The server's own code over a fake SSH pool, writing a real audit file."""

    def __init__(self, tmp_path: Path, spec: dict) -> None:
        self.host = HostConfig(
            alias="web",
            hostname="10.0.0.1",
            user="diag",
            key="/k",
            curl_targets=["localhost"],
            log_sources={"api": {"kind": "docker", "container": "api"}},
            elevated=["dmesg-recent"],
        )
        self.log = tmp_path / "audit.jsonl"
        self.result = ExecResult(0, "fine\n", "", False, 1)
        self.sent: list[str] = []
        self.probe: tuple[str | None, int] | SSHError = (FP, 0)
        self.app = server.AppContext(
            settings=Settings(hosts={"web": self.host}),
            spec=spec,
            pool=SimpleNamespace(run=self._run, shim_probe=self._probe),  # type: ignore[arg-type]
            audit=AuditLog(self.log),
            expected_fingerprint=FP,
            shim_versions={},
        )
        self.ctx = SimpleNamespace(request_context=SimpleNamespace(lifespan_context=self.app))

    async def _run(self, _host: HostConfig, wire: str, **_: object) -> ExecResult:
        self.sent.append(wire)
        return self.result

    async def _probe(self, _host: HostConfig) -> tuple[str | None, int]:
        if isinstance(self.probe, SSHError):
            raise self.probe
        return self.probe

    def records(self) -> list[dict]:
        return [json.loads(line) for line in self.log.read_text().splitlines()]


@pytest.fixture
def rig(tmp_path: Path, spec: dict) -> Rig:
    return Rig(tmp_path, spec)


def _refused(rig: Rig, coro: object, match: str) -> dict:
    with pytest.raises(ToolError, match=match):
        asyncio.run(coro)  # type: ignore[arg-type]
    (record,) = rig.records()
    return record


def test_a_command_the_host_refuses_is_a_refusal_not_a_result(rig: Rig) -> None:
    """Exit 92 from the shim was returned as output and logged as `allowed`."""
    rig.result = ExecResult(92, "", "Rejected: 'df' is not permitted on this host\n", False, 1)
    record = _refused(rig, server.run_command(rig.ctx, "df -h"), "not permitted on this host")
    assert record["decision"] == "rejected"
    assert record["requested"] == "df -h"
    assert record["reason"] == "'df' is not permitted on this host"


def test_a_command_that_itself_exits_92_is_still_a_result(rig: Rig) -> None:
    """curl exits 92 on an HTTP/2 stream error; that ran, so it is not a refusal."""
    rig.result = ExecResult(92, "", "curl: (92) HTTP/2 stream 1 was not closed cleanly", False, 1)
    res = asyncio.run(server.run_command(rig.ctx, "curl http://localhost/"))
    assert res.exit_code == 92
    assert rig.records()[0]["decision"] == "allowed"


def test_fan_out_reports_a_host_refusal_as_not_ok(rig: Rig) -> None:
    rig.result = ExecResult(92, "", "Rejected: no\n", False, 1)
    (res,) = asyncio.run(server.run_on_hosts(rig.ctx, ["web"], "df -h"))
    assert not res.ok and "Rejected: no" in (res.error or "")


@pytest.mark.parametrize(
    ("probe", "match"),
    [
        (SSHError("could not connect to host 'web': TimeoutError"), "could not connect"),
        (("0" * 12, 0), "runs a newer"),
        ((None, 1), "no safereach-shim"),
    ],
)
def test_a_host_that_never_got_the_command_is_logged(rig: Rig, probe: object, match: str) -> None:
    rig.probe = probe  # type: ignore[assignment]
    record = _refused(rig, server.run_command(rig.ctx, "uptime"), match)
    assert record["decision"] == "error" and record["requested"] == "uptime"
    assert rig.sent == []


def test_connection_failure_is_logged_for_every_kind_of_call(rig: Rig) -> None:
    rig.probe = SSHError("down")
    for coro in (
        server.read_logs(rig.ctx, "api"),
        server.run_elevated(rig.ctx, "dmesg-recent"),
        server.run_in_container(rig.ctx, "api", "ls /app"),
    ):
        with pytest.raises(ToolError, match="down"):
            asyncio.run(coro)
    assert [r["decision"] for r in rig.records()] == ["error"] * 3


@pytest.mark.parametrize("flag", ["-k", "--insecure"])
def test_insecure_curl_is_refused_in_both_spellings_and_logged(rig: Rig, flag: str) -> None:
    record = _refused(rig, server.run_command(rig.ctx, f"curl {flag} https://localhost/"), "TLS")
    assert record["decision"] == "rejected"


def test_unknown_names_and_bad_arguments_are_logged(rig: Rig) -> None:
    calls = [
        (server.read_logs(rig.ctx, "nope"), "not a log source"),
        (server.read_logs(rig.ctx, "api", lines=0), "lines must"),
        (server.read_logs(rig.ctx, "api", since="yesterday"), "must be relative"),
        (server.run_elevated(rig.ctx, "nope"), "not an elevated recipe"),
        (server.run_in_container(rig.ctx, "", "ls"), "invalid container"),
        (server.run_in_container(rig.ctx, "api", "ls '"), "could not parse"),
    ]
    for coro, match in calls:
        with pytest.raises(ToolError, match=match):
            asyncio.run(coro)
    records = rig.records()
    assert [r["decision"] for r in records] == ["rejected"] * len(calls)
    assert records[0]["requested"].startswith("@logs ")
    assert rig.sent == []


def test_every_tool_says_it_is_read_only() -> None:
    tools = asyncio.run(server.mcp.list_tools())
    assert len(tools) == 9
    for tool in tools:
        hints = tool.annotations
        assert hints is not None, tool.name
        assert hints.read_only_hint is True and hints.destructive_hint is False, tool.name


def test_instructions_reach_the_client_whole_and_name_real_tools() -> None:
    import re

    text = server.mcp.instructions or ""
    assert 0 < len(text.encode()) < 2048  # some clients cut it there
    names = {t.name for t in asyncio.run(server.mcp.list_tools())}
    assert {"read_logs", "run_command", "describe_commands"} <= names
    mentioned = set(re.findall(r"`([a-z]+_[a-z_]+)`", text))
    assert mentioned <= names, mentioned - names
