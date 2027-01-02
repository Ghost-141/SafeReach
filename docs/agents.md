# Connecting agents

`safereach install` registers the MCP server with the coding agents on this machine so
each of them can reach your enrolled hosts. The README's
[Connecting your agents](../README.md#connecting-your-agents) has the short version.

## Supported agents, and how each is found

| Agent | Detected by | Registered by |
|---|---|---|
| Claude Code | `claude` on `PATH` | `claude mcp add safereach --scope user -- <command>` |
| Claude Desktop | its config file or directory | entry under `mcpServers` in `claude_desktop_config.json` (Linux `~/.config/Claude/`, macOS `~/Library/Application Support/Claude/`, Windows `%APPDATA%\Claude\`) |
| Codex CLI | `~/.codex/` | entry under `mcp_servers` in `~/.codex/config.toml` |
| Cursor | `~/.cursor/` | entry under `mcpServers` in `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/` | entry under `mcpServers` in `~/.codeium/windsurf/mcp_config.json` |
| VS Code / Copilot | `code` on `PATH` | `code --add-mcp '{...}'` |
| Zed | `~/.config/zed/` | entry under `context_servers` in `settings.json` — not `mcpServers` |
| Gemini CLI | `~/.gemini/` | entry under `mcpServers` in `~/.gemini/settings.json` |

Detection is deliberately generous: a present config *directory* counts, so an agent you
installed but have not yet configured is still picked up. It is also deliberately local:
it looks in your home directory and your `PATH`, so an agent installed for another user
is invisible.

## What gets written

The same registration everywhere, rendered per agent:

```json
{ "command": "uvx", "args": ["safereach@0.4.0"] }
```

For file-based agents the entry is **merged** into the existing config: the file is read,
a timestamped backup is written next to it, safereach's entry is added or replaced under
that agent's key, and nothing else in the file changes: other MCP servers, other settings,
comments and formatting stay as they are. Settings you added to safereach's own entry (`env`,
timeouts, `enabled`, auto-approved tools) are kept too; only `command` and `args` are set.
The newest five backups are kept. Comments and trailing commas are accepted where the agent
accepts them (Zed, VS Code, Gemini CLI). A file laid out in a way the tool cannot edit safely,
such as Codex servers in an inline table, is left alone, and the command to add by hand is
printed. Two agents have shapes that are easy to get wrong
and fail silently, VS Code's `servers` and Zed's `context_servers`, which is why each has
its own adapter rather than a shared template.

Re-running `install` is idempotent. `safereach uninstall` removes only safereach's entry
and leaves the rest of the file alone.

`CLAUDE_CONFIG_DIR` is honoured for Claude Code. If `claude mcp add` fails, the previous
registration is put back. An agent already registered to a newer release is not moved back
to an older one unless you pass `--force`.

## Options

```bash
safereach install --list                # detect and show, change nothing
safereach install                       # every detected agent
safereach install codex zed             # only these, detected or not
safereach install --launcher script     # the installed console script instead of uvx
safereach --config ~/ops/hosts.yaml install   # register with a specific hosts.yaml
safereach install --unpinned            # register bare `uvx safereach` — not recommended
```

**The pin.** `install` registers `uvx safereach@<the version that is running>`. Bare
`uvx safereach` would refetch the newest release from PyPI on every launch, which for a
tool holding production SSH keys is a standing supply-chain exposure on the one component
whose job is to be a security boundary. Upgrades are therefore deliberate:
`uvx safereach@latest update` moves the agents to the newest release when you run it. See
[Upgrading](../README.md#upgrading).

**Launchers.** `--launcher auto` (the default) picks `uvx` when it is on `PATH`, because
it is the one form that works identically in every agent and does not depend on a
virtualenv path that only exists on the machine that created it. `--launcher script`
registers the `safereach` console script instead — the one on `PATH` from a
`uv tool install` or `pipx` install, or failing that `python -m safereach` from the
current interpreter, which is what a source checkout needs. Run through `uvx`, it looks past
uv's own cache and refuses when there is no lasting install, because a cache path stops
working at the next `uv cache clean`. `--launcher uvx` forces
`uvx` even when `auto` would not have chosen it.

## When an agent is not listed

Name it anyway: `safereach install cursor` writes the entry whether or not the directory
exists. If the agent keeps its config somewhere this tool does not know, the JSON above is
all it needs — put it under the agent's MCP servers key by hand, and it will launch the
same pinned command.
