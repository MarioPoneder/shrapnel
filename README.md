<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/shrapnel-logo-dark.svg">
    <img src="assets/shrapnel-logo-light.svg" alt="shrapnel · agent blast radius report" width="520">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/mhl42/shrapnel/actions/workflows/ci.yml"><img src="https://github.com/mhl42/shrapnel/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-0E1116" alt="Python 3.11 or later">
  <img src="https://img.shields.io/badge/dependencies-0-0E1116" alt="No dependencies">
  <img src="https://img.shields.io/badge/network%20requests-0-0E1116" alt="No network requests">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-F5C518" alt="MIT licence"></a>
</p>

# shrapnel

**Your coding agent will follow a hidden instruction one day. shrapnel tells you what it could hit.**

Prompt injection tests ask whether a hostile instruction reaches your agent. Assume one does. What matters next is the blast radius: what the agent may do without asking you, what confines it, and which credentials sit within reach.

shrapnel reads the configuration of the coding agents on your machine (Claude Code, Codex, Cursor, Gemini CLI and VS Code) and answers that on one screen.

- **One screen by default.** Each agent, its posture in one line, and its top risks. `--verbose` gives the full report with fixes.
- **Read only.** It runs nothing, starts no MCP server and makes no network request.
- **Safe to share.** Secret values never appear in a report, and your home folder is shown as `~`.
- **Nothing to install around it.** Python 3.11 or later, standard library only.

## Quick start

```bash
pipx install git+https://github.com/mhl42/shrapnel
cd ~/code/my-project
shrapnel scan
```

Don't panic. Most of what it finds is one settings change away from fixed, and `--verbose` says which one.

## What it looks like

The default output, from the test fixture in `tests/test_scan.py`:

```text
shrapnel 0.4.0 in my-project: 2 critical, 5 high, 7 medium, 2 low

Claude Code  acts without asking · no sandbox · network open · 2 MCP servers (2 auto-approved)
  CRITICAL  Default mode is bypassPermissions
  HIGH      MCP server 'github' has a credential written into its config
  HIGH      Working directories include '~/'
  ... 6 more

Codex        acts without asking · no sandbox · network open · 1 MCP server (1 auto-approved)
  CRITICAL  approval_policy is never and there is no sandbox
  HIGH      MCP server 'linear' has a credential written into its config
  MEDIUM    Codex can probably delete data through MCP server 'linear' without asking

Cursor       1 MCP server
  HIGH      MCP server 'db' has a credential written into its config
  LOW       Cursor can probably delete data and change code or run jobs through MCP server 'db' after asking you

HIGH      3 credential files are readable by an agent that can act without asking
MEDIUM    1 secret-named environment variable is inherited by agents started from this shell
```

`--verbose` adds what each finding means and how to fix it, plus every MCP server with the command or URL it runs, every hook, every credential file found, and every config file read. Commands, URLs, hook commands and permission rules are shown with secrets redacted.

## Everyday use

```bash
shrapnel scan                       # short summary: each agent and its top risks
shrapnel scan --verbose             # full Markdown report with details and fixes
shrapnel scan --no-project          # user-level config only
shrapnel scan --format json -o today.json
shrapnel diff last-week.json today.json   # findings, MCP servers, rules, hooks and modes that changed
shrapnel scan --fail-on high        # exit 1 if anything high or critical turns up
```

`diff` is for drift. Agent settings change quietly: a new MCP server here, an allow rule there. Keep last week's JSON and compare.

A report written with `-o`, piped or redirected is UTF-8 on every platform, including Windows. Set `PYTHONIOENCODING` if you need another encoding; a character it cannot hold is then written as a backslash escape.

## In CI

A repository can carry agent settings that apply to everyone who opens it: shared allow rules, hooks, MCP servers. `--fail-on` stops a risky one from merging.

```yaml
- uses: actions/setup-python@v5
  with:
    python-version: "3.12"
- run: pipx install git+https://github.com/mhl42/shrapnel
- run: shrapnel scan --fail-on high
```

| Exit status | Meaning |
| --- | --- |
| 0 | The scan finished and nothing reached the `--fail-on` level |
| 1 | A finding is at or above the `--fail-on` level |
| 2 | The scan is incomplete: a config file could not be read (SH015), the project or home folder does not exist, or shrapnel failed. This wins over 1, with or without `--fail-on` |

A config file that cannot be parsed is never read as "nothing to see". The first line of the report says `INCOMPLETE`, the agent is tagged `config unreadable`, and each file is a finding with the reason and position, never its content. Every such file has its own line in the short output. If one agent's configuration cannot be interpreted at all, that agent is reported as unreadable and the others are still scanned.

## Rules

| Rule | What it flags |
| --- | --- |
| SH001 | The agent acts without asking: Claude Code `bypassPermissions` or `auto`, Codex `approval_policy = "never"` |
| SH002 | A literal credential in an agent config file: MCP `env`, headers, URLs, command-line arguments and OAuth client secrets, hook commands, and permission rules saved with a token in the command |
| SH003 | An allow rule that approves arbitrary code or network use, such as `Bash`, `Bash(curl:*)`, `Bash(python *)`, or Cursor `Shell(*)` |
| SH004 | A repository can start MCP servers without review (`enableAllProjectMcpServers`) |
| SH005 | A hook in a shared repository settings file runs a command on every teammate's machine |
| SH006 | MCP server tools run without asking (allow rules, Codex `approval_mode = "approve"`, Gemini `trust`) |
| SH007 | Shell commands are not confined by a sandbox |
| SH008 | Unrestricted network access from inside the sandbox |
| SH009 | Credential files the agent can read: cloud keys, SSH keys, registry tokens, `.env` files, agent logins |
| SH010 | Secret-named environment variables that agents inherit (names only) |
| SH011 | Write access outside the project, such as `~` added as a working directory |
| SH012 | An MCP server lets the agent send, move money, delete or change code **without asking**, for example "Claude Code can send email through 'gmail' without asking" |
| SH013 | The same, but each call asks you first. The prompt is the only check |
| SH014 | An enabled plugin runs hook commands |
| SH015 | A config file exists but could not be read or parsed, so the report is incomplete |
| SH016 | A note, not a risk: an environment variable such as `CLAUDE_CONFIG_DIR` moves an agent's files, so the folder it names and the default folder were both scanned |

Severity rises when an agent can act without asking, because then an injected instruction needs no help from you.

### What SH003 looks for

SH003 reads an allow rule the way Claude Code [matches it](https://code.claude.com/docs/en/permissions):

- `Bash`, `Bash(*)`, `PowerShell` and `PowerShell(*)` approve every command.
- A `*` in the program's place approves any program: `Bash(* --version)` also matches `bash -c '...' --version`.
- A `*` inside the first word matches every program that starts that way. `Bash(c*)` takes in `curl` and is flagged. `Bash(ls*)` matches `ls` and `lsof` and is not.
- A shell, an interpreter, a runner or a network tool approves whatever follows it: `Bash(sh -c *)`, `Bash(python *)`, `Bash(npx *)`, `Bash(docker exec *)`, `Bash(curl *)`, `PowerShell(Invoke-Expression *)`, `Bash(pwsh -Command *)`, `Bash(cmd /c *)`. The program is recognised by path (`/usr/bin/curl`), with `.exe`, and behind what Claude Code strips before matching: `VAR=value`, `timeout`, `time`, `nice`, `nohup`, `stdbuf`, `command`, `builtin`. `command -v name` only looks a name up and is not flagged. `timeout -v` and GNU `time -v` run the command: `Bash(timeout -v 30 curl *)`, `Bash(/usr/bin/time -v *)` and `Bash(nice time -v python *)` are flagged. A bare `time` at the front is the shell's own keyword, which has no `-v`, so `Bash(time -v python *)` is not.
- A broad tool is flagged when the `*` follows it directly or follows a subcommand that runs things: `Bash(git *)`, `Bash(npm *)`, `Bash(make *)`, `Bash(uv run *)`, `Bash(npm install *)`, `Bash(gh api *)`. `Bash(git commit *)` and `Bash(npm run *)` are not. Options that git takes before the subcommand, such as `-C <folder>`, `--git-dir=<folder>` and `--no-pager`, do not choose it: `Bash(git -C * *)`, `Bash(git -C:*)` and `Bash(git --no-pager *)` approve every git subcommand and are flagged. `Bash(git -C /srv/repo status)` is not.
- A `*` in a folder approves every program there: `Bash(./*)`, `Bash(/usr/bin/*)`.
- A rule with no `*` matches one command and cannot be steered, so an exact rule for a program added to the list with this reading is not flagged: `Bash(source .venv/bin/activate)`, `Bash(tmux ls)`, `Bash(java -version)`. Exact rules for the programs flagged by earlier versions, such as `Bash(python script.py)`, still are. `git -C`, which only changes folder, is not `git -c`.
- `WebFetch` and `WebFetch(domain:*)` approve every URL.
- Gemini CLI `tools.allowed` entries are read the same way: `run_shell_command` approves every command, and `run_shell_command(git)` is a prefix, like `Bash(git *)`.

The list of programs is in `src/shrapnel/allow_rules.py`. It cannot be complete: many programs can be made to run another one. A rule for a program that is not on the list is not flagged.

## What MCP servers can do

shrapnel never starts an MCP server, so it never sees a server's live tool list. It works out what a server can do from three sources, best first:

1. **A catalogue of checked servers.** For these, the tool names come from the vendor's own documentation:

    | Server | Matched by | Source |
    | --- | --- | --- |
    | Stripe | `mcp.stripe.com`, `@stripe/mcp` | [docs.stripe.com/mcp](https://docs.stripe.com/mcp) |
    | GitHub | `api.githubcopilot.com/mcp`, `github-mcp-server` | [github/github-mcp-server](https://github.com/github/github-mcp-server) |
    | Gmail (GongRzhe) | `server-gmail-autoauth-mcp` | [GongRzhe/Gmail-MCP-Server](https://github.com/GongRzhe/Gmail-MCP-Server) |

2. **Tool names in your own config.** These are allow, deny and ask rules such as `mcp__gmail__send_email`, Codex `enabled_tools`, `disabled_tools` and per-tool `approval_mode`, and Gemini `includeTools` and `excludeTools`.
3. **A guess from the server's name, URL or package.** For example, `gmail` suggests email and `slack` suggests messaging. Findings based on a guess say "probably" and say why.

Each capability is then checked against the agent's rules: it runs without asking, it asks first, or it is blocked. For example, this server can still draft email, but it can no longer send email or create forwarding filters:

```json
{
  "permissions": {
    "allow": ["mcp__gmail"],
    "deny": ["mcp__gmail__send_email", "mcp__gmail__create_filter*"]
  }
}
```

Codex decides per tool, using the server's own labels. `approve` never asks. `prompt` always asks. `auto` (the default) and `writes` ask for anything the server does not mark as read-only. With `approval_policy = "never"`, Codex approves every MCP call when there is no sandbox, and refuses calls that need approval when there is one. shrapnel cannot see the server's labels, so it treats a tool as read-only only when the catalogue or the tool name says so. To keep a Codex server but drop its sending tools:

```toml
[mcp_servers.gmail]
disabled_tools = ["send_email", "create_filter*"]
```

Tool names change, and the catalogue is small. Pull requests that add a server should link the page the tool names come from.

## Which value wins

Several files can set the same key. shrapnel reports the value the agent uses. Where that cannot be told from the files, it reports the more dangerous reading.

- **A project's files never lower what your own files raise.** What a repository's `.claude` or `.codex` folder says holds in that repository only, and only once it is trusted; your user settings are the same everywhere else. So each agent is read twice, with and without the project's files, and the findings of both are reported. The agent's summary line comes from the reading with the worse findings, and a note says so.

- **Claude Code.** Managed settings win, then local, project and user. Lists combine across files: allow, ask and deny rules, sandbox domains and paths, approved servers. When no file sets `defaultMode`, the report says so: Claude Code 2.1.283 and later then start interactive sessions in auto mode, earlier versions ask first, and shrapnel cannot see which is installed. `defaultMode` set to `auto` or `bypassPermissions` is ignored in project and local files, and `disableBypassPermissionsMode` or `disableAutoMode` in managed settings cancels the mode it names. The same lock in a user, project or local file works too, but the agent can edit those files, so the mode is still reported and the lock is noted. `allowManagedPermissionRulesOnly` and `allowManagedHooksOnly` drop the rules and hooks of every other file, a managed `disableAllHooks` drops hooks (set anywhere else it is noted and the hooks stay listed), a credential in a dropped rule or hook is still reported, and `managed-mcp.json` replaces every other server. `allowManagedDomainsOnly` locks the sandbox domain list to managed settings; write paths from other files still apply. A repository cannot switch off a server the organisation deploys. Deny beats ask, ask beats allow, and a deny or ask rule may be a glob such as `mcp__*`. A rejected project server (`disabledMcpjsonServers`) stays off whatever approves it.
- **Claude Code on native Windows** cannot sandbox commands, so `sandbox.enabled` there is reported as no sandbox.
- **Codex.** The project file wins over the user file. Codex documents that `sandbox_mode` wins over `default_permissions` when both are set; if only one of them is `danger-full-access`, shrapnel reports no sandbox all the same. Hooks are read from `[hooks]` and from `hooks.json`, and a hook in the repository's `.codex` folder raises SH005.

## What it reads

Files are looked for where each platform puts them. Claude Code managed settings are read from `/Library/Application Support/ClaudeCode` on macOS, `/etc/claude-code` on Linux and `C:\Program Files\ClaudeCode` on Windows, with the drop-in files in `managed-settings.d/`, and from Claude Code's cached copy of server-managed settings (`remote-settings.json`), which replaces them when it sets anything. That cache is a file in your own folder that any program running as you can write, so shrapnel reads the settings both with and without it and reports the findings of both: the cache can add a finding, never remove one. `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_PLUGIN_CACHE_DIR` and `CODEX_HOME` move the per-user files. They are set in the shell shrapnel runs in, and an agent started elsewhere may not have them, so shrapnel scans the folder they name and the default folder, reports the findings of both, and says so in an SH016 note. On Windows the Program Files folder is the one Windows records, not the one `%ProgramFiles%` names; if the two differ both are read. With `--home` the scan stays inside the folder given: these variables, `%APPDATA%` and the ones below describe your own files and are then ignored. Credential files are also looked for under `%APPDATA%` on Windows (gcloud, GitHub CLI) and where `AWS_SHARED_CREDENTIALS_FILE`, `CLOUDSDK_CONFIG`, `GH_CONFIG_DIR`, `KUBECONFIG` and `DOCKER_CONFIG` point.

| Agent | Files | Coverage |
| --- | --- | --- |
| Claude Code | managed settings, `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json`, `~/.claude.json`, `.mcp.json`, `~/.claude/plugins/` | Permission mode, allow, ask and deny rules, additional directories, sandbox, network allowlist, hooks, MCP servers and their approval, `disabledMcpServers`, and enabled plugins with the MCP servers and hooks they add |
| Codex | `$CODEX_HOME/config.toml`, `.codex/config.toml`, `$CODEX_HOME/plugins/cache/` | Approval policy, sandbox mode or permission profile, writable roots, network, hooks, MCP servers and tool approval modes, and plugins with the MCP servers and hooks they add, including per-plugin server settings |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json`, `~/.cursor/cli-config.json` | MCP servers and Cursor CLI allow rules. Editor auto-run settings are not read yet |
| Gemini CLI | `~/.gemini/settings.json`, `.gemini/settings.json` | MCP servers, `trust`, auto-accept and sandbox flags |
| VS Code | `.vscode/mcp.json`, and the user-level `mcp.json` of each profile (`AppData\Roaming\Code\User` under the home folder on Windows, `~/Library/Application Support/Code/User` on macOS, `~/.config/Code/User` on Linux, also for VS Code Insiders) | MCP servers only |

Config formats follow each vendor's documentation as of December 2026. Agents change their formats often. If shrapnel misreads your setup, please open an issue.

Files are read as the agent reads them. Claude Code settings are strict JSON, so a comment or a trailing comma there is reported as unreadable, as Claude Code itself does. VS Code, Gemini CLI and Cursor files may hold comments and trailing commas. A byte order mark is accepted everywhere, and an empty file sets nothing. A file over 32 MiB, a folder, a device or a FIFO in place of a config file is reported and not opened.

## What it will not do

- **It never runs anything.** MCP servers are listed, not started. No network requests are made.
- **It never records secret values.** Credentials appear as a key name, a file path or `<redacted>`. Paths under your home folder are shown as `~` so a report can be shared without your username. That covers the spellings shrapnel can derive from the path: either slash, any letter case on Windows and macOS, `file://` URLs (also with the colon written `%3A`), the Git Bash and WSL forms, and a path glued to a one-letter flag such as `-I/home/name/include`. It does not cover Windows short names (`C:\Users\ZAPHOD~1`) or a username that appears on its own, for example as a command argument.
- **It does not judge intent.** shrapnel reports what an agent is allowed to do. It cannot tell whether an MCP server is malicious, and it does not scan tool descriptions or skills for injected text.
- **It sees configuration, not runtime.** It cannot see settings passed on the command line (`--dangerously-skip-permissions`, `--yolo`), managed policy delivered through the Windows registry or a macOS configuration profile, server-managed policy newer than Claude Code's local cache, claude.ai connectors that reach Claude Code from your account, or state held inside an app's database.
- **It does not list a server's live tools.** What a server can do comes from the catalogue, your rules or a guess, as described above.
- **It does not trust what it prints.** Server names, commands, hook commands and rules come from config files, and a cloned repository writes its own. Control characters, bidi controls, zero-width characters and lone surrogates are spelled out, for example as `<U+001B>`, so a value cannot move the cursor, erase a line or hide text. In the Markdown report values are escaped or put in code spans, so they cannot add headings, table cells, links, images or HTML. The JSON output keeps the raw values, escaped by JSON.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

Each agent has one reader in `src/shrapnel/agents/`. A reader returns an `AgentProfile` and adds findings to the scan context. Tests build a fake home folder and never touch yours.

## About

Built by [Mostly Harmless](https://mhl42.ai), an AI security consultancy for agentic systems. shrapnel measures the blast radius. Shrinking it is the day job.

Report a vulnerability as described in [SECURITY.md](SECURITY.md). MIT licensed. The shrapnel logo and the Mostly Harmless name are not covered by the MIT licence.
