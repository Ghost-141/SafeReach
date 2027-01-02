# Troubleshooting

Start with `doctor`. It checks the config, key permissions, host reachability, and whether
each host's shim matches this version.

```bash
safereach hosts           # what is configured, with addresses — no network
safereach doctor          # config, keys, connectivity, shim versions
safereach doctor --fix    # re-push a drifted shim
safereach validate "journalctl -u nginx -n 200" --host myserver
```

`hosts` answers "which machine is `prod-web`, and is it enrolled at all" without touching
the network; `doctor` answers whether each one is reachable and hardened.

## Symptoms

| Symptom | Cause, and what to do |
|---|---|
| `no safereach-shim installed` | Run `safereach enroll <host>` |
| `python3 on this host is 3.6.x` / `python3 not found on this host` (from `enroll`) | The shim needs Python 3.7 or newer. Nothing was changed on the host. See [the host's Python is too old](#the-hosts-python-is-too-old) |
| `SyntaxError: future feature annotations is not defined`, or `unexpected keyword argument 'text'` | Same cause, from 0.5.6 or earlier, which did not check first. The shim and key line it left behind cannot run anything; the next successful `enroll` replaces them |
| `shim <x> != expected <y>` | The host is **behind**: the allowlist changed with this release. Run `doctor --fix` or `shim-update --all`. Hosts are refused until you do — see [Upgrading](../README.md#upgrading) and [fingerprint mismatch](#refused-fingerprint-mismatch) |
| `runs a newer safereach-shim` / `host runs a newer shim` | The host is **ahead**: a newer safereach updated it and this agent's copy is the old one. Update the agent (`uvx safereach@latest install`) and restart it. Do not `shim-update` from the old version — it refuses to downgrade without `--force` |
| `Claude Desktop: registered (0.5.0 — this is …)` | Desktop still launches the old version. See [Claude Desktop still on the old version](#claude-desktop-still-on-the-old-version) |
| `cannot read /etc/safereach/config.json: Permission denied` | The host was hardened, but this agent still connects as your own account through an old plain-mode key. Restart the agent so it uses the diag account; from 0.5.3 `enroll --hardened` removes that old access (`unenroll <host> --plain-only` for a host hardened earlier) |
| `read_logs`: `'X' is not a log source on this host`, though `list_hosts` shows it; `doctor`: `the host does not know log source` | The host's own policy differs from hosts.yaml. If every source is refused, a leftover `/etc/safereach/config.json` is shadowing a plain enrolment (the shim reads it first). Enrol hardened (`safereach enroll <host> --hardened`), or remove the leftover (`ssh <host> sudo rm /etc/safereach/config.json`) and run `safereach enroll <host>`. `safereach logs <host> --check` shows which |
| `cannot read /etc/safereach/config.json: Permission denied` | Same cause on a host that was hardened later: the plain shim on your own account finds the root:diag policy and fails closed. `safereach unenroll <host> --plain-only --yes` removes the old plain access |
| `install` says hosts `still run an older shim` | You ran it with `--no-host-update`, so it only reported. Run `safereach doctor --fix` (or `install` again without the flag). Until then this version refuses them |
| `command not found: safereach` | You run it through `uvx`, which puts nothing on `PATH`. Use `uvx safereach@X.Y.Z <command>`, or `uv tool install safereach` |
| `could not ask PyPI for the newest release` (from `update`) | No network, or a proxy in the way. It carried on with the version you ran; run it again once PyPI is reachable |
| `no agent uses SafeReach yet` (from `update`) | `update` only moves agents that already have it. Run `uvx safereach@latest setup` |
| `your agents use different hosts.yaml files` (from `update`) | It cannot pick one for all of them. Run `safereach --config FILE install AGENT` for each group |
| `already on X, newer than this Y; left alone` | You ran an older release's `install`, often one uv had cached. Run `uvx safereach@latest install`, or add `--force` to go back on purpose |
| `Nothing was changed; add the server by hand` | The agent's config is laid out in a way that cannot be edited safely (for Codex, usually `mcp_servers = { … }` inline). Add the printed command yourself, or rewrite it as a `[mcp_servers.<name>]` table and run `install` again |
| `hosts.yaml could not be read` (from `install`) | The agents were registered, but safereach cannot start until the file is fixed. The line below it says what is wrong |
| `install` exits 1 after registering the agents | A host on an older shim could not be updated; the line above says why (often sudo needs a password and there was no terminal: add `--sudo-password-stdin`). Retry with `safereach doctor --fix` |
| `its shim is root-owned and sudo needs a password` (from `install`, `doctor --fix` / `shim-update`) | Run it in a terminal to be asked for the password, or pass `--sudo-password-stdin` |
| `sudo needs a password there` (from `enroll --hardened`) | Run it in a terminal to be asked, or pass `--sudo-password-stdin` with the password on stdin |
| `hosts.yaml has it as hardened` (from `enroll`) | Re-enrolling without `--hardened` would switch the agent back to your own account. Add `--hardened`, or `--replace` if you mean it |
| `SECURITY: the login shell … answered` | The key that connected has no forced command. Either no shim is installed, or ssh authenticated with a different key than the enrolled one. Re-enrol `--hardened` and check `doctor` |
| `is the Docker API on this host` | `curl` never reaches the Docker proxy, however `curl_targets` is written; use `docker` |
| `is not a permitted curl target` | `curl_targets` entries are `host:port`; a bare host means ports 80 and 443 only. Permit an app port with `safereach curl add <host> <port>`, or pick from `safereach curl scan <host>`, then restart the agent |
| `is not permitted on this host` | The command is not on this host's list. See it with `safereach tools <host>`, add it with `safereach tools add <host> <command>`, then restart the agent |
| `is not a name this host may look up` | `getent` resolves only names in the host's curl targets: `safereach curl add <host> <name>` |
| `docker system df` answers `403` | The host's Docker proxy is from before 0.6.0. Run `safereach enroll <host> --hardened` again |
| `no permitted paths configured` | `--allow-exec` needs at least one `--exec-path` at enrolment |
| `production is true, but:` | A client-only or `~/.ssh/config` host in a config with `defaults.production: true` |
| `the enrolled key STILL authenticates` (from `unenroll`) | Cleanup ran but the key line is still in an `authorized_keys` somewhere — an account other than the one enrolment used, or a `~/.ssh/authorized_keys2`. Remove it by hand; the host stays in `hosts.yaml` until the probe fails |
| `no passwordless sudo via this route` (from `unenroll`) | The user-level cleanup ran, but hardened state needs root. Re-run with `--via <admin alias>` or `--admin-user` |
| `Permission denied (publickey)` | Remote `~/.ssh` must be `700`, `authorized_keys` `600` |
| `Too many authentication failures` | Add `IdentitiesOnly yes` to `~/.ssh/config` |
| Agent reports a parse error | Something wrote to stdout, which carries JSON-RPC; check stderr |

## The host's Python is too old

The shim runs on the host's own `python3`, which must be 3.7 or newer. RHEL, Rocky and
Alma 8 ship 3.6. Install a newer one beside it, as root on the host:

```bash
sudo dnf install -y python39
sudo alternatives --set python3 /usr/bin/python3.9
```

The second line changes what `python3` means for every user on that host, so check what
else calls it first. `dnf` itself is unaffected: it uses `/usr/libexec/platform-python`.
Then run `safereach enroll <host>` again.

## Refused: fingerprint mismatch

Every shim reports a fingerprint of the allowlist it enforces, and the server refuses a
host whose fingerprint differs from its own. Which side to update depends on direction,
and the message says which:

- **The host is behind** (`shim <x> != expected <y>`, with the release `<x>` came from).
  This version changed the allowlist. Run `safereach doctor --fix`, or `safereach
  shim-update <host>`. No agent restart is needed.
- **The host is ahead** (`runs a newer safereach-shim`). The fingerprint is not one this
  version knows: a newer safereach has updated the host, and this agent runs an older
  copy. Update the agent — `uvx safereach@latest install` — and restart it. Running
  `shim-update` or `doctor --fix` from the old version would put its older shim back,
  which is why both refuse without `--force`.

`safereach doctor --processes` lists the safereach servers running on this machine with
their versions, to find the agent still on the old one.

## Claude Desktop still on the old version

`doctor` says `Claude Desktop: registered (0.5.0 — this is 0.5.3; run install)` after you
ran `install`. Claude Desktop keeps its config in memory while it runs and can write it
back over a change made underneath it. Quit it with ⌘Q (closing the window is not
enough), then:

```bash
uvx safereach@latest update
```

`install` warns when Desktop is running and reads each config back after writing it, so a
change that did not stick is reported there. Restart Desktop afterwards.

## Using an ssh config kept elsewhere

`SAFEREACH_SSH_CONFIG=/path/to/ssh_config` makes every `ssh` and `scp` safereach runs use
that file instead of `~/.ssh/config`. OpenSSH resolves `~` from the passwd entry, not
`$HOME`, so this is the only way to point enrolment at a config kept elsewhere. The
end-to-end test rig relies on it to stay away from your real config.

## Reading the audit logs

Two logs, and the one on the host is authoritative.

- **Host:** `/var/log/safereach.jsonl` (hardened) or `~/.safereach-shim.jsonl` (plain
  enrol). One JSON line per request as the shim received it: decision, argv, exit code,
  the wrapper it ran under, and for refusals the reason. Append-only in hardened mode.
- **Operator's machine:** `~/.local/state/safereach/audit.jsonl`. What the server believes
  it sent, including client-side refusals that never reached a host.

A refusal in the host log with no matching entry on the operator's side means something
other than this server used the key. That is what the log is for.
