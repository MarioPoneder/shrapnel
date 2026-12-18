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
- Command lines, URLs, hook commands and permission rules are printed, with secrets redacted. Where a credential belongs, the whole value is hidden to the end of the argument, whatever it looks like: after a secret-sounding flag (`--token x`), under a secret-sounding key (`API_KEY=x`), in a header (`Authorization: Bearer x`, `Cookie: ...`), and in a URL's userinfo, query string and fragment. When the word after such a flag is itself a flag, it and the word after it are hidden as well. Known token shapes are hidden anywhere in a report, a server name or a setting included.
- A server's command line and URL are never shown less carefully than shrapnel 0.3.0 showed them. Whatever that version hid there is hidden now, and a test compares the two on generated input. One thing is shown in a credential's place: a value that is, as a whole, a pointer that cannot be the secret itself: `${NAME}`, `${env:NAME}`, `${input:id}`, `{env:NAME}`, `$env:NAME`, `op://...`. `$NAME` and `%NAME%` are hidden there, because nothing expands them in an argument list.
- Hook commands and permission rules are shell text, which 0.3.0 printed whole. There, three more things are shown in a credential's place: `$NAME` and `%NAME%` in upper case, which a shell expands; a `*`, which is a rule pattern; and the word after a flag that takes no credential (`--password-stdin`, `--token-file`, and flags ending in `-fd`, `-env` or `-name`). A word followed by a colon in the middle of a command (`grep password: file`) is not read as a key. An argument that is itself a command line, such as the string after `sh -c`, was also printed whole by 0.3.0. Inside it the word after a flag that takes no credential is shown, and `$NAME`, `%NAME%` and `*` are hidden.
- Not hidden anywhere: a secret with no recognisable shape passed as a bare argument or after a flag with a dull name (`-p x`, `--config x`, `-e API_TOKEN x`), and a short or letters-only token in a URL path or host name.
