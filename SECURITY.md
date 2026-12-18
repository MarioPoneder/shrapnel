# Security policy

## Report a vulnerability

Report a vulnerability in private: open the **Security** tab of this repository and select **Report a vulnerability**. Do not open a public issue for it.

Include the commit you tested, your platform, the agent configuration involved (with secrets removed), and what happened.

## Supported versions

Only the latest commit on `main` gets security fixes.

## Scope

shrapnel promises three things. A break in any of them is a vulnerability:

- A secret value from a config file, credential file or environment variable appears in a report, in Markdown or JSON.
- shrapnel runs a program, starts an MCP server, or makes a network request.
- shrapnel writes anywhere other than the `--output` path you gave it.

These are not vulnerabilities, but we want to hear about them as bugs:

- A risky setting that shrapnel misses or misreads (a false negative).
- A finding that is wrong for your setup (a false positive).
- A config format change in a supported agent.

## Known limits

- What an MCP server can do comes from a small catalogue, from tool names in the agent's rules, or from a guess based on the server's name. shrapnel never lists a server's live tools, so a server that is renamed or wrapped can be misjudged.
- Codex skips the approval prompt for tools a server labels read-only. shrapnel cannot see those labels, so a server that labels a sending tool read-only would be reported as asking when it does not.
- Codex plugins installed from a remote ChatGPT plugin service are not in the local cache and are not read.
- shrapnel reads configuration files. It cannot see command-line flags, server-managed policy, or settings stored in an application database.
- Secret detection is based on key names and known token shapes. A credential stored under an unremarkable key name in an unusual format can be missed by SH002. In `env` and headers it is still never printed, because shrapnel prints key names, not values.
- Command lines, URLs, hook commands and permission rules are printed, with secrets redacted. Where a credential belongs, the whole value is hidden to the end of the argument, whatever it looks like: after a secret-sounding flag (`--token x`), under a secret-sounding key (`API_KEY=x`), in a header (`Authorization: Bearer x`, `Cookie: ...`), and in a URL's userinfo, query string and fragment. Only a strict pointer is shown there: `${NAME}`, `$NAME`, `%NAME%`, `${env:NAME}`, `${input:id}`, `op://...`. Known token shapes are hidden anywhere in a report, a server name or a setting included. Not hidden: a secret with no recognisable shape passed as a bare argument or after a flag with a dull name (`-p x`, `--config x`, `-e API_TOKEN x`), and a short or letters-only token in a URL path or host name.
