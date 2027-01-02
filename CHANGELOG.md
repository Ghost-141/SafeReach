# Changelog

All notable changes, newest first. Versions are PyPI releases; each is tagged `vX.Y.Z`.
Every entry says what a user has to do on upgrade, because a shim fingerprint change
refuses every host until `safereach shim-update --all` runs.

## 0.7.0 — one command to set up, one to update

The shim fingerprint is **unchanged**, so hosts already on the 0.6.0 shim need nothing.

```bash
# on a Mac, quit Claude Desktop first (⌘Q)
uvx safereach@latest update
```

- **`safereach setup` does a first install in one go.** It lists the servers in
  `~/.ssh/config` you can already reach, asks which to use, enrols them, and registers with
  every agent on the machine. `setup <server>` adds one later, `--hardened` uses a dedicated
  account, and `--yes` asks nothing. Running it again changes nothing that is already right.
- **`safereach update` does an upgrade in one go.** It finds the newest release, moves the
  agents that already use SafeReach to it, and updates hosts on an older shim. An agent you
  took SafeReach out of stays out, and a custom `--config` is kept. New commands are
  permitted on existing hosts only if you say yes; `--yes` leaves them off.
- **Every wait shows that it is working.** In a terminal the current step has a moving mark
  and a running clock, with a count where several hosts are tried, and says how long it took.
  `doctor`, `tools`, `logs`, `curl scan`, `shim-update` and `unenroll` used to go quiet while
  they waited on a host. Piped output stays plain lines.
- `enroll`, `install`, `shim-update` and the rest work as before.

## 0.6.0 — more diagnostics, and a command to choose them

The shim fingerprint **changes** (`d802528869b7` → `de741ebd66bb`), so **every host needs the new
shim**. `install` updates the agents and then the hosts:

```bash
# quit Claude Desktop first (⌘Q), or it may write its old config back
uvx --refresh safereach@0.6.0 install
uvx safereach@0.6.0 tools add --all defaults    # permit the new tools on existing hosts
uvx safereach@0.6.0 tools add <host> kubectl    # optional: only where you want it
```

Then restart your agents. An existing host keeps its list of permitted commands until you
change it. For `docker system df` on a hardened host, also re-run `enroll <host> --hardened`.

- **`safereach tools` chooses what the agent may run on a host**: `tools <host>` lists,
  `tools add` and `tools remove` change the host's policy and `hosts.yaml` together. Until
  now `kubectl` was supported but there was no working way to turn it on, and a refusal did
  not say so.
- **Re-enrolling keeps that list.** It was reset to the default in `hosts.yaml`, so a tool
  added by hand was refused again.
- **New tools, on by default for new hosts**: `nvidia-smi`, `vmstat`, `iostat`, `lsblk`,
  `lscpu` and `getent`; `nproc` and `hostnamectl` are now on by default as well.
  `nvidia-smi` never shows process names, which can carry arguments. `vmstat` and `iostat`
  need a count with an interval, so they always finish.
- **kubectl: `rollout status` and `rollout history`**, and the usual short flags `-n`, `-A`,
  `-o`, `-l`, `-c` and `-p`, also before the subcommand (`kubectl -n prod get pods`).
  `rollout restart` and `undo`, secrets and `-o yaml` stay refused.
- **`docker events`**, for the last hour unless told otherwise, never live. Exec events and
  labels are left out because they carry passwords. **`docker system df`** for disk use.
- **`ip -br addr` works.** The other order was accepted, but `ip` itself rejects it, so no
  form of these options worked; both orders now do.
- **DNS**: `getent ahosts <name>`, for names in the host's curl targets.
- **TLS expiry**: `curl -vI https://…` shows the certificate's dates.

## 0.5.7 — `enroll` checks the host's Python first

The shim fingerprint is **unchanged**, so hosts already on the 0.5.5 shim need nothing.

```bash
# quit Claude Desktop first (⌘Q), or it may write its old config back
uvx --refresh safereach@0.5.7 install
```

- **`enroll` checks the host's Python before it changes anything.** The shim needs Python
  3.7 or newer; on RHEL, Rocky or Alma 8, where `python3` is 3.6, enrolment used to install
  the shim and the key line and then fail on a `SyntaxError`. It now stops first and prints
  how to install a newer one. With several hosts, the others are still enrolled.
  `provision` and `shim/install.sh` check too.
- **`enroll` says what it is doing at each step.** It was silent through seven or more SSH
  connections, which on a host with slow logins looked like a hang.
- **The README said "any Python 3" for managed hosts.** It is 3.7 or newer.

## 0.5.6 — install, upgrade and uninstall fixes

The shim fingerprint is **unchanged**, so hosts already on the 0.5.5 shim need nothing.

```bash
# quit Claude Desktop first (⌘Q), or it may write its old config back
uvx --refresh safereach@0.5.6 install
```

- **Your own settings on the safereach entry survive an upgrade.** `env`, timeouts,
  `enabled = false` and auto-approved tools were dropped from every agent; now only
  `command` and `args` change. Comments, formatting and accented characters in the rest of
  the file stay as they were.
- **Codex: `install` no longer writes a second, invalid section** when the header has a
  comment after it or quotes around the name, and `uninstall` also removes sub-tables such
  as `env`. An inline `mcp_servers = { … }` is refused, with the command to add by hand.
- **Every config edit is checked before it is written**: the result must parse and differ
  only in safereach's entry. Files are replaced in one step, and symlinks and modes kept.
- **Claude Code keeps its old registration when adding the new one fails.**
  `CLAUDE_CONFIG_DIR` is honoured, so a good registration is no longer reported as missing.
- **Zed, VS Code and Gemini CLI configs with comments or trailing commas work.**
- **`install` fails on an unreadable `hosts.yaml`** instead of finishing as if the hosts had
  been checked.
- **`--launcher script` no longer registers a path in uv's cache**, which broke at the next
  cache clean.
- **Printed commands work for `uvx` users**: `uvx safereach@0.5.6 doctor --fix` rather than
  a bare `safereach` that is not on `PATH`.
- **An older release's `install` leaves agents on a newer one alone** unless `--force`.
- **`uninstall vscode` removes the entry** from the default profile; it used to print `ok`
  and do nothing.
- **Config backups are pruned to the newest five per file.** They can hold other servers'
  tokens. Backups made by earlier versions count, so older ones go at the next change.

## 0.5.5 — fewer refusals of safe requests

In one operator's audit log, 11% of calls were still refused after 0.5.4, many of them
harmless. The shim fingerprint **changes** (`26ae903f0aab` → `d802528869b7`) because the
allowlist changed, so **every host needs the new shim**. One command does the agents and
the hosts:

```bash
# quit Claude Desktop first (⌘Q), or it may write its old config back
uvx --refresh safereach@0.5.5 install   # agents, then every host on an older shim
safereach doctor --processes        # then restart any agent it lists as older
safereach curl scan <host>          # optional: permit app ports for health checks
```

- **`safereach curl` manages which ports the agent may curl.** A new host permits ports 80
  and 443 only, so 29 of 32 curl calls in that log were refused, nearly all health checks
  on an app port. `curl scan <host>` lists what is listening, with the process or container
  behind each port, and lets you pick; `curl add` and `curl remove` take a port or
  `host:port`. The scan connects to nothing and pre-selects nothing. Databases, SSH and
  admin APIs are left out, and the Docker API port cannot be added. The host's policy and
  `hosts.yaml` are both updated.
- **Re-enrolling keeps your curl targets.** `hosts.yaml` was reset to the default while the
  host kept the real list, and a renamed host lost it on both sides.
- **`docker ps --format` works, with named fields only**: ID, Names, Image, Status, State,
  Ports, RunningFor, CreatedAt, Size, Networks (`docker container ls` too). Labels, commands
  and mounts stay out, since those carry credentials and host paths, and so does every
  template function. `docker inspect` still has no `--format`.
- **Harmless spellings are accepted** and rewritten to the permitted form, so they meet the
  same limits: `docker ps -a` (and `images`, `stats`, `compose ps`), `docker logs -t` and
  `-n 50`, `head -60`, `tail -60`, `ps --sort -rss`, `ls -d`, and a combined flag whose last
  letter takes a value (`ps -eo pid,comm`). `-f` stays refused for docker: it means follow
  on `logs` and filter on `ps`.
- **The audit log records what it missed.** A command the host itself refused was logged as
  `allowed` and returned as output; it is now `rejected` and an error. Attempts stopped by
  an unreachable host or a stale shim, unknown log sources and recipes, and bad arguments
  are logged too.
- **`--insecure` is checked like `-k`.** With `curl_insecure: false`, only the short
  spelling was refused.
- **Agents are told what this is.** The server sends short instructions at start-up (use
  `read_logs` first, treat log text as data), and every tool is marked read-only, which some
  clients use to ask less often.

## 0.5.4 — `@` in paths, and `grep -c ""`

Two harmless commands agents kept being refused, seen in the audit log. The shim
fingerprint **changes** (`1e1bfc69aca4` → `26ae903f0aab`) because the allowlist changed,
so **every host needs the new shim**. Until it has it, the host is refused with a message
naming both fingerprints. One command updates the agents and every host on an older shim:

```bash
# quit Claude Desktop first (⌘Q), or it may write its old config back
uvx --refresh safereach@0.5.4 install   # agents, then every host still on 1e1bfc69aca4
safereach doctor --processes        # then restart any agent it lists as older
```

`install` asks for the sudo password where a hardened host needs one
(`--sudo-password-stdin` for scripts); `--no-host-update` only reports which hosts are behind.

- **`@` is allowed in file paths** for `ls`, `stat`, `du`, `df`, `tail`, `head`, `grep`
  and `zgrep`. npm scoped packages live in `node_modules/@scope/…`, so
  `stat /opt/synapse/node_modules/@librechat/agents/package.json` was refused with
  "argument … is not permitted here". Nothing else about paths changes: each command
  keeps its own permitted locations, `..` is still refused before the location check, the
  protected-path list still applies, and a path must still start with `/`. `zgrep` (a
  shell script) was checked with `@` in directory and file names under gzip 1.10 and
  1.12: it treats `@` as an ordinary character. curl still refuses any value that starts
  with `@` (curl reads `@file` as the contents of a local file).
- **`grep` and `zgrep` accept an empty pattern**, so `grep -c "" /var/log/x.log` counts
  lines. It matches every line of a file the path rules already allow, which `grep .`
  could already do. The empty argument reaches grep on the host as one argument, through
  both the shim's JSON wire format and the quoted command line a plain host gets. Only the
  pattern may be empty; an empty file argument is still refused.
- **`grep` still cannot read application code.** `grep` and `zgrep` are limited to
  `/var/log/` and the host's registered log directories, by design, so
  `grep -r "" /opt/synapse/node_modules/@librechat/…` stays refused. Only `ls` and `stat`
  (names, sizes and dates, never contents) and `du` reach `/opt`.

## 0.5.3 — safer setup and upgrades

Fixes from rolling out 0.5.2, where the tool did the wrong thing without saying so or gave
advice meant for a different situation. Nothing in this release changes what an agent may
read. The shim fingerprint is **unchanged** (`1e1bfc69aca4`), so **hosts need no update**:
no `shim-update`, no `doctor --fix`, no re-enrolment. Only the agents move:

```bash
# quit Claude Desktop first (⌘Q), or it may write its old config back
uvx --refresh safereach@0.5.3 install   # agents, and any host still on an older shim
safereach doctor --processes        # then restart any agent it lists as older
```

- **`enroll` merges into `hosts.yaml` instead of replacing it.** `enroll dgx --hardened`
  replaced a four-host file with dgx alone. Now only the hosts in the run are replaced or
  added; every other entry, `defaults:` and the comments stay byte for byte. A backup
  (`hosts.yaml.bak-<time>`, last 5 kept) is written first, the file is replaced through a
  temp file and a rename, and the result is reported (`1 enrolled (dgx), 3 kept (…)`).
  `--replace` keeps the old whole-file behaviour. A host's existing name is kept.
- **Re-enrolling a hardened host without `--hardened` is refused** (unless `--replace`):
  it would have moved the agent back onto your own account without a word.
- **Re-enrolment keeps log sources the host has but `hosts.yaml` lacks.** It reads the
  host's own policy and says which sources came only from there.
- **`enroll --hardened` works when sudo asks for a password.** It checks for passwordless
  sudo first; otherwise it asks once per host (or reads `--sudo-password-stdin`) and sends
  the password on the session's stdin, never in argv, a log or `hosts.yaml`. A guard
  makes sure a password sudo did not read is never run or echoed. `--no-prompt` still
  fails fast.
- **Hardening a host removes its old plain-mode access.** Left behind, the plain-mode shim
  found the new root-owned policy, could not read it, and refused every command
  (`cannot read /etc/safereach/config.json`). `enroll --hardened` now removes our key line
  and `~/.local/bin/safereach-shim` from your account and says so; other
  `authorized_keys` lines are untouched. `unenroll <host> --plain-only` does just that.
- **`provision` works on hosts from `~/.ssh/config`.** It planned to connect to
  `imtiaz@None` and create a user `None`. It now resolves them with `ssh -G`, refuses
  anything it cannot resolve, never makes your own account the diag user, and provisions
  them the way `enroll --hardened` does, updating the `hosts.yaml` entry.
- **The fingerprint error says which side is behind.** A host on a known older shim gets
  `shim-update` / `doctor --fix`, as before. A host on a shim this version does not know
  — in practice one a newer safereach updated — tells you to update the agent
  (`uvx safereach@latest install`) and restart it. `doctor --fix` and `shim-update` no
  longer push an older shim over a newer one without `--force`.
- **`doctor` checks which version each agent runs.** `registered (0.5.0 — this is 0.5.3;
  run install)` is a problem, an unpinned registration a warning, and Claude Code is read
  from `~/.claude.json` instead of being skipped. `doctor --processes` lists running
  safereach servers and flags older ones to restart. `doctor` also no longer crashes on a
  host entry with no `key:`.
- **One command upgrades everything: `install` now updates hosts that are behind.** It
  used to change nothing on a host, so after a release that changed the shim every host
  kept the old one and was refused — which looked like the update never reached the
  servers. After registering the agents, `install` checks every host and updates each
  one on a known older shim exactly as `doctor --fix` does: asking for a sudo password
  where needed (or `--sudo-password-stdin`), and proving the update with the enrolled
  key. A host on a newer shim is never touched, and an unreachable one is listed.
  `install` exits non-zero if a host that needed an update did not get one.
  `--no-host-update` only reports; `--no-host-check` leaves the hosts alone. **This is
  a change of default: `install` now writes to your servers.**
- **`doctor --fix` and `shim-update` update a root-owned shim when sudo wants a
  password.** They used `sudo -n` only, so a hardened host whose admin's sudo asks for a
  password stayed on the old shim. They now ask for it (or read
  `--sudo-password-stdin`), the same way `enroll --hardened` does, and still prove the
  update with the enrolled key.
- **`install` warns when Claude Desktop is running**, reads every config back after
  writing it, names the agents to restart, and warns about older servers still running.
- **Next steps fit the situation.** `enroll` suggests `install` only when an agent is not
  registered or is on another version, and otherwise says to restart agents. `logs
  add/remove/scan` say agents see the change after a restart. The `hosts.yaml` headers
  point at `enroll <alias> --hardened`.
- **`logs scan` says what the account cannot read**: one line when it cannot reach Docker
  or syslog, pointing at `enroll <alias> --hardened` (never at the docker group).
- **The scan prompt acts on whole lines only.** A pasted shell command toggled item 3
  (from `-maxdepth 3`) and ignored the rest; now anything that is not an item number
  changes nothing and is named, with a hint when the line looks like a command.

- **A leftover `/etc/safereach/config.json` no longer silently disables a plain
  host.** The shim reads that file before the plain-mode
  `~/.config/safereach-shim/config.json`, so a host enrolled plain after an earlier
  hardened attempt ignored its own policy: every log source was "not a log source on
  this host" (found live: 28 of 28 on one host), or, when the file was root:diag 0640,
  every command failed "cannot read … Permission denied". Plain `enroll` now refuses on
  such a host before touching it and names both ways out (`--hardened`, or remove the
  leftover). `doctor` reads one log source per host and fails a host whose policy does
  not know it, `logs --check` explains the cause and exits 1, and an agent's
  `read_logs` refusal says the lists are out of step instead of leaving it to guess.
- **`logs --check` no longer reports a missing container as `ok`.** "Error response
  from daemon: No such container" is a failure now.

Checked end to end on the test rig (`tests/e2e/test_setup_upgrade.py`): the 0.5.2 rollout
path, including a second admin whose sudo wants a password (enrolment, and a stale
root-owned shim updated by a single `install`, and by `doctor --fix`), with the password
checked absent from the host's journal and auth log.

## 0.5.2 — searching rotated logs

An agent investigating an incident could not find a request ID from earlier in the week.
The app compressed every earlier day's log to `.gz`, and on a host enrolled before 0.5.0
nothing could search those files — while `read_logs` answered "no lines matched" instead
of saying it had skipped them. The shim fingerprint **changes** (allowlist and shim), so
update every host once:

```bash
uvx safereach@0.5.2 install
safereach doctor --fix
```

- **`zgrep` is permitted wherever `grep` is.** Hosts enrolled before 0.5.0 kept an allow
  list without `zgrep`, so rotated `.gz` logs were unsearchable there. `zgrep` is `grep`
  over decompressed text under the same path rules, so it is now implied — no
  `hosts.yaml` edit or re-enrolment needed.
- **`read_logs` with `grep` searches the whole `since` window,** rotated files included,
  up to the newest 32 files (two weeks of an app that writes an error and a debug file a
  day). It read at most the three newest before, whatever `since` said. Without `grep` it
  still tails the newest files. Empty files are skipped, so they do not use up the cap.
  Checked against the live host before release: a request ID from five days earlier,
  in a compressed file, is now found, where the same search returned nothing on 0.5.1.
- **Nothing is skipped silently.** When files fall outside the cap, or compressed files
  cannot be read on a host that permits neither `grep` nor `zgrep`, the note says how
  many and why.
- **`grep -l` / `zgrep -l`** (`--files-with-matches`) are allowed: they print only the
  names of matching files, which is how to find which day's log holds an ID. `grep` and
  `zgrep` take up to 32 files in one call; every path is held to the same rules.
- **Host names match case-insensitively** when exactly one host matches. An agent still
  using the old spelling `Synapse-Sandbox` for `synapse-sandbox` was refused outright.

## 0.5.1 — updating hosts enrolled before 0.5.0

Fixes the upgrade to 0.5.0. Hosts enrolled with an earlier version could not be moved to
the new shim, so the 0.5.0 agent refused every one of them and no logs could be read.
The shim fingerprint is **unchanged** from 0.5.0 (`230f8a1d93ee`). Upgrade with:

```bash
uvx safereach@0.5.1 install
safereach doctor --fix          # updates every stale host and verifies it
safereach logs scan <host>      # then choose each host's log sources
```

- **`shim-update` works on plain hosts.** It connected to `admin@hostname`, which for a
  host resolved through `~/.ssh/config` (no `hostname` in `hosts.yaml`) became
  `user@None`; and it only installed the hardened `/usr/local/bin` shim, never the
  `~/.local/bin` one a plain enrolment's forced command runs. It now reaches the host
  the way `unenroll` does (`--via`, else the host's ssh alias, else `admin@hostname`),
  sends the shim in one SSH call, and replaces whichever shim the host has — the
  user-level one without root, the root-owned one under `sudo -n`.
- **An update is reported only once it is proved.** `shim-update` and `doctor --fix`
  now check that the enrolled key answers with the new fingerprint. A copy into a path
  the forced command does not run is reported as a failure, not as "updated".
- **`doctor --fix` uses the same updater**, so it no longer assumes the `hosts.yaml`
  key is an ssh alias (a renamed host could not be fixed). `--via` and `--admin-user`
  are accepted.
- **A fixed host works without restarting the agent.** The MCP server cached a stale
  shim answer for the whole session; it now re-checks on the next call, and the refusal
  names `shim-update <alias>` / `doctor --fix`.

## 0.5.0 — reading the logs that matter

The shim fingerprint **changes** (validator, spec and shim all changed), so every host
needs the new shim; hosts are refused until they have it. Upgrade with:

```bash
uvx safereach@0.5.0 install                       # repoint the agents
safereach enroll web-1 db-1 …                     # every host, in ONE command (plain)
safereach enroll web-1 db-1 … --hardened          # or this, for hardened hosts
```

Re-enrolling installs the new shim and runs the new log-source scan. Name every host in
the one `enroll` run: enrolment writes `hosts.yaml` from the hosts in that run.
`shim-update --all` also installs the shim on hosts addressed as `admin@hostname`, but
skips the scan. To use `zgrep` on a host enrolled earlier, add it to that host's `allow`
list in `hosts.yaml`.

Everything below was exercised against two live production hosts (a PM2/Node API host
and a 20-container Docker host) before release: every log-read failure an agent had hit
on them now succeeds or comes back with an actionable refusal.

- **Log sources, found at enrolment.** `enroll` now scans each host for where its logs
  really are — well-known locations, files running processes hold open, PM2 log
  directories, units whose journal is empty, containers — and shows a checklist with
  recently written sources pre-ticked. Chosen sources are named (`shop-api`, `nginx`,
  `worker`) and stored in the host's policy and `hosts.yaml` as `log_sources`.
  `--accept-detected`, `--no-discover` and `--log-source NAME=SPEC` cover scripted runs.
  On `--hardened` hosts the diag group gets ACL read access to each chosen directory.
- **New MCP tool `read_logs(source, grep, since, until, lines)`.** Reads a named source;
  the host resolves the name, so the agent never composes a path. Listed in
  `describe_commands` and `list_hosts`.
- **New `safereach logs`**: `logs HOST [--check]`, `logs scan HOST`, `logs add HOST
  NAME=SPEC`, `logs remove HOST NAME`. Updates the host's policy in place (and its ACLs),
  then `hosts.yaml`. `doctor` points out hosts with no log sources.
- **Application log directories.** `safereach enroll <host> --log-path DIR` (repeatable)
  lets `tail`, `head`, `grep`, `zgrep`, `ls` and `stat` read an app's own log directory
  as well as `/var/log`. The directory is checked on both sides (no broad roots, nothing
  under `/etc`, `/proc`, `/sys` or container storage, nothing on the protected-path list),
  and the shim re-checks every path after resolving symlinks. Kept on re-enrolment;
  listed to the agent by `describe_commands`.
- **Long log output keeps the newest lines.** `journalctl`, `docker logs`, `kubectl logs`,
  `tail`, `grep`, `zgrep` and `dmesg` overflow from the end, not the start, cut on a line
  boundary, with a separate budget (`max_log_output_bytes`, default 128 KB). The shim
  streams into bounded buffers instead of collecting everything, and tells the client
  when it cut, so `truncated` is now true whenever anything was dropped.
- **Regex in search patterns.** `| ( ) $ \` inside quotes are ordinary characters:
  `grep -E "timeout|ECONNRESET"`, `journalctl --grep "^Error.*$"`. Unquoted, they are
  refused exactly as before.
- **New `zgrep`** for rotated `.gz` logs, in the same locations as `grep`.
- **Fixes.** `ls /var/log` (no trailing slash) is accepted. `ps --sort=-rss` is no longer
  accepted by the client and then refused by the shim.
- **Hints.** A unit with an empty journal, a restricted `dmesg`, and an unreadable file
  now come back with a `hint` naming the next step. A command killed by a signal says
  which one.
- **Secret-value digests on plain hosts.** Plain enrolment now also learns HMAC digests
  of the host's `.env` values (when passwordless sudo is available), so a password that
  appears bare in an application log is masked — previously only `--hardened` had this.
- **Protected paths.** Hidden directories can no longer be log paths (except
  `~/.pm2/logs/`), and PM2's `dump.pm2*` and `module_conf.json` — which hold every PM2
  app's environment — are on the built-in protected list. Found by the live test: the
  scan had offered `~/.pm2/` as a log directory.
- **Log output is cleaner.** Terminal colour codes are stripped; a container's stderr is
  merged into its log in order (many services log only to stderr); hidden bookkeeping
  files in a log directory are skipped by `read_logs`.

## 0.4.0 — operating a fleet: list hosts, unenrol hosts

Upgrade with `uvx safereach@0.4.0 install`. The shim fingerprint is **unchanged**, so no
`shim-update` and no re-enrolment: hosts keep working as they are.

- New `safereach unenroll <host>`: takes a host out. Removes our key line, the shim and
  policy, and in hardened mode the sshd drop-in, sudoers entry, Docker proxy and the diag
  account's key, then **proves the enrolled key no longer authenticates** before dropping
  the host from `hosts.yaml`. The diag account and the host's audit log are kept unless
  `--remove-user` / `--purge-log` say otherwise. `--local-only` drops the entry for a host
  that no longer exists. Exercised end to end: the suite unenrols the rig host last and
  checks nothing is left.
- New `safereach hosts`: every configured host as a table — alias, address, user, port,
  mode (`enrolled`, `ssh-config`, `client-only`) and description. Reads `hosts.yaml`
  only, so it is instant and works offline. `--json` prints the same list on stdout for
  scripting. The MCP tool `list_hosts` still hides addresses from the agent; this is the
  operator's view.

## 0.3.0 — host state: policy file, proxy socket, sshd, sudoers, key pinning

**This is the first release after 0.1.1.** The 0.1.3 and 0.2.0 entries below were never
published on their own; their changes shipped here. Upgrading from 0.1.1 therefore needs
all three steps, in this order:

```bash
uvx safereach@0.3.0 install         # repoint the agents
safereach shim-update --all         # the 0.2.0 fingerprint change; hosts are refused until this runs
safereach enroll <host> --hardened  # the 0.3.0 host-state changes; idempotent, one per host
```

- `/etc/safereach/config.json` is installed `0640 root:diag` instead of `0644`. It holds
  the HMAC key for the secret digests; world-readable, any local user could brute-force
  weak values offline.
- The digest key is delivered inside the enrolment script on stdin, never as a sudo
  argument — sudo logs its argv to the journal, which the diag account reads.
- The Docker proxy is pinned by image digest and listens on a unix socket readable by
  the diag group only, not on a loopback TCP port every local user could reach. Falls
  back to uid-filtered TCP where the socket bind is not possible, and says which.
- An sshd `Match User diag` drop-in duplicates the key-line restrictions at the daemon
  level and caps sessions at 4. Written only where sshd includes `sshd_config.d`,
  validated with `sshd -t` and `sshd -T -C user=diag`, removed if either fails.
- `provision` writes the same sudoers block and recipe table as `enroll --hardened`;
  recipes use bare binary names and the sudoers line carries the path `command -v`
  finds on that host, so the two cannot disagree.
- Uploads go to a `mktemp -d` directory on the host, not fixed names under `/tmp`.
- The server pins the SSH agent to the enrolled key's identity. asyncssh otherwise tries
  every agent key first, and on a plain-enrol host the operator's own key is authorised
  for the same account — without the forced command.
- `check_connectivity` and `doctor` now report `unrestricted` when a login shell, not
  the shim, answers the version probe on a host that requires one: that is a key with
  shell access, not a missing package, and the message says so.

## 0.2.0 — closes the secret-leak paths found in review

*Not published separately; shipped in 0.3.0.*

Every deployed shim is refused until `safereach shim-update --all` runs: the fingerprint
changed, and a host on the old rules is refused rather than quietly served. Upgrade with
`uvx safereach@0.3.0 install`, then `safereach shim-update --all`.

**Removed capabilities (Layer 0)** — each was reproduced returning secrets:
- `curl_targets` entries are now `host:port`; a bare host covers 80 and 443 only. It used
  to cover every port on the box, which put the Docker API, Elasticsearch, Consul and
  anything else on loopback one GET away. The host's own Docker API port is refused
  before the allowlist is consulted, however it is listed. `-L`/`--location` are denied.
- `docker inspect` has no `--format`: a Go template reaches `Config.Env` in text form,
  past the JSON mask. `docker history` is denied (`ENV`/`ARG` build layers).
- `systemctl cat` is denied (prints `Environment=` verbatim). `ps` loses every full-format
  flag; `-o` is an enumerated column alphabet without `args`/`cmd`/`command`.
- `run_in_container`: `cat`/`tail`/`head`/`grep` may only read under `--exec-path`
  prefixes written into the host policy, and refuse everything when none are set.
  `--allow-exec` now requires `--exec-container` and `--exec-path`. `/proc/*`, `/sys/*`
  and shell history files join the compiled-in deny list, as do this tool's own policy
  file and binary.
- `du` loses `/home/` and is capped at depth 3. `kubectl describe configmap` is denied,
  and resource abbreviations (`sa`, `cm`) are canonicalised before any deny is checked.

**Structural scrubs** — by shape, not by keyword: `systemctl status` CGroup lines are
reduced to PID and executable; values under `Environment:` in `kubectl describe` are
masked; `Cmd`/`Entrypoint`/`Args` in `docker inspect` JSON go through the argument
patterns in place.

**Redaction (last layer)** — identifiers ending in `_KEY`, `_SALT`, `_DSN`, `_PASS`,
`PASSPHRASE`; `--password x` / `--token=x` style arguments; `mysql -pX`, `redis-cli -a X`;
Stripe, Google, Anthropic, OpenAI, GitLab, GitHub fine-grained, Slack app, SendGrid, Vault,
Docker Hub, npm, PyPI and AWS STS token formats.

**Host-side cost bound** — every command runs under `nice -n 19`, `ionice -c 3` and
`prlimit --cpu` where present.

**`defaults.production: true`** — the server refuses to start with any client-only or
`~/.ssh/config` host, so the weaker modes are a startup error.

**Enforcement** — the spec linter now fails the build if any of the above is added back,
if the protected-path list shrinks below a frozen floor, or if any path prefix could reach
the policy file or the shim. The reproduction strings from the review are in the attack
corpus and run through the built shim as well as the in-process validator.

## 0.1.3

*Not published separately; shipped in 0.3.0.*

- **The published wheel could not enrol a host.** 0.1.0 and 0.1.1 packaged
  `shim_main.py` but not the builder that assembles it, so `enroll`, `provision`,
  `shim-update` and `doctor --fix` all failed from a `uvx` install with
  "cannot locate shim/build.py or a packaged safereach-shim". Only source checkouts
  worked, and every test ran from one.
- The bundler now lives inside the package (`safereach.shimbuild`) and builds the shim
  at runtime from the installed `validator.py`, `redact.py`, `commands.yaml` and
  `shim_main.py`. There is no pre-built artifact to go stale, and the fingerprint the
  shim reports matches the one the server expects by construction.
- New `safereach shim-build [--out PATH | --print-version]` for hand-configured hosts
  and for checking an install can produce a shim at all.
- The release smoke test now builds a shim from the installed wheel, runs it, and
  compares its fingerprint with the server's. A new test does the same in the suite.

## 0.1.2

- `--version` reported `0.1.0` from the 0.1.1 package. `__version__` was a hard-coded
  literal alongside the one in `pyproject.toml`, and the two drifted.
- That mattered beyond the banner: `install` pins agents to `__version__`, so installing
  0.1.1 would have written `uvx safereach@0.1.0` into every agent's config — wiring them
  to the previous release.
- `__version__` is now read from installed package metadata, so it cannot disagree with
  the wheel it came from. Two tests hold it: one comparing against `pyproject.toml`, one
  asserting the registration pins the running version.

## 0.1.1

**Terminal output**
- `--help`, `doctor`, `discover` and `install --list` render as tables with a shared
  colour vocabulary, so a status means the same thing in every command
- the console is bound to **stderr**, never stdout — stdout carries JSON-RPC in server
  mode, and one styled byte there corrupts the stream for every agent. Five tests hold
  that line, including one asserting the bundled shim still imports no `rich`
- colour is dropped when piped and when `NO_COLOR` is set

**Help**
- commands are grouped by task with a quick start on top, rather than listed
  alphabetically — the generated list said which commands existed, not which to run first
- every subcommand gained a description; `help=` only ever fed the parent's listing, so
  `safereach enroll --help` had been flags and nothing else
- `safereach` with no arguments on a terminal now shows help instead of starting a silent
  server and appearing to hang. Agents launch it over a pipe, so the two cases are
  distinguishable
- added `--version`

**Release automation**
- publishing is triggered by a version change rather than by merging. PyPI versions are
  immutable, so publishing on every merge would fail on the first merge that did not bump
- PEP 740 attestations bind each artifact to the commit and workflow that built it
- the GitHub release is tagged only after a successful upload, so a tag always names
  something installable

## 0.1.0 — initial release

**Core**
- MCP server (SDK v2, stdio) exposing eight read-only diagnostic tools
- Two-sided validation: client-side for error quality, remote shim as the real boundary
- Structured argv over the wire — no tokenisation on the remote side, so the two
  validators cannot disagree about quoting
- Connection pooling, per-command timeouts, output caps, concurrent fan-out

**Security**
- SSH forced command; enrolment verifies the restriction and refuses the host if an escape
  succeeds
- Hardened mode: unprivileged account, root-owned shim and policy, read-only Docker proxy,
  exact-match sudoers, append-only audit log
- Four-layer secret protection (structural · paths · names · digests), applied on the host
- Spec linter enforcing non-destructiveness at build time
- Shim fingerprinting: a drifted host is refused, not warned about

**Allowlist** — `journalctl`, `systemctl`, `dmesg`, `df`, `du`, `free`, `uptime`, `nproc`,
`hostnamectl`, `ps`, `ss`, `ip`, `tail`, `head`, `grep`, `stat`, `ls`, `docker`, `curl`,
`kubectl`

**Known limits**
- Masking is best-effort for unstructured text; Layers 0–1 are structural, 2–3 are not
- The `diag` account is in `adm`, so it can read `/var/log` — inherent to being useful
- Kubernetes RBAC is not automated; the allowlist is not a substitute for a read-only Role
- ~900 lines of security-critical code with no external audit yet

---
