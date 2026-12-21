"""SH003: which allow rules approve arbitrary code or network use.

The matching follows https://code.claude.com/docs/en/permissions (December 2026). Each group
below names the sentence in that page it relies on.
"""

import json
from pathlib import Path

import pytest

from shrapnel.allow_rules import risky_allow_rule, risky_gemini_tool
from shrapnel.context import ScanContext
from shrapnel.scan import run

RISKY = [
    # "Bash(*) is equivalent to Bash and matches all Bash commands."
    "Bash", "Bash(*)", "Bash()", "Bash(:*)",
    # "a bare PowerShell or PowerShell(*) matches every command"
    "PowerShell", "PowerShell(*)",
    # "The :* suffix is an equivalent way to write a trailing wildcard"
    "Bash(curl *)", "Bash(curl:*)", "Bash(python3 *)", "Bash(python3.12 -c *)", "Bash(node -e *)",
    # "In Bash(* --version), the * stands in for the program, so any program matches."
    "Bash(* --version)", "Bash(*curl*)", "Bash(py* script.py)", "Bash(* *)", "PowerShell(* -WhatIf)",
    # "Bash(ls*) ... matches lsof too": a `*` inside the first word matches every program that starts that way
    "Bash(c*)", "Bash(cur*)", "Bash(/usr/bin/pyth*)", "Bash(s*)", "Bash(npm*)", "Bash(git*)", "PowerShell(i*)",
    "Bash(npm* test)",  # the `*` takes in spaces: `npm exec something test` matches
    # "A deny rule doesn't match the same program by path": an allow rule written with a path does
    "Bash(/usr/bin/curl *)", "Bash(./node_modules/.bin/tsx *)", "Bash(C:\\Python313\\python.exe *)",
    'Bash("C:\\Program Files\\nodejs\\node.exe" *)', "Bash(curl.exe *)",
    # "Claude Code strips a fixed set of wrappers ... timeout, time, nice, nohup, and stdbuf,
    #  plus the shell builtins command and builtin" and leading environment variable assignments
    "Bash(timeout 30 curl *)", "Bash(nohup python *)", "Bash(nice -n 10 bash *)", "Bash(command curl *)",
    "Bash(FOO=bar curl *)", "Bash(A=1 B=2 sh -c *)", "Bash(timeout *)", "Bash(time *)",
    # "Claude Code doesn't strip development environment runners such as direnv exec, devbox run,
    #  mise exec, npx, and docker exec ... matches whatever comes after run"
    "Bash(npx *)", "Bash(docker exec *)", "Bash(devbox run *)", "Bash(mise exec -- *)", "Bash(direnv exec . *)",
    "Bash(uv run *)", "Bash(uvx *)", "Bash(bunx *)", "Bash(poetry run *)", "Bash(npm exec *)", "Bash(go run *)",
    # "Bash(git *) allows every git command" and "git -c core.fsmonitor=<script> diff main"
    "Bash(git *)", "Bash(git:*)", "Bash(git * main)", "Bash(git -c *)", "Bash(npm *)", "Bash(make *)", "Bash(gh api *)",
    "Bash(pip install *)", "Bash(npm install *)",
    # shells and interpreters the old list did not have, Windows ones included
    "Bash(pwsh -Command *)", "Bash(powershell *)", "Bash(cmd /c *)", "Bash(cmd.exe /c *)", "Bash(wsl *)",
    "Bash(dash *)", "Bash(busybox *)", "Bash(py *)", "Bash(awk *)", "Bash(sudo -u build *)", "Bash(xargs *)",
    "Bash(env *)", "Bash(sh -c *)", "Bash(socat *)", "Bash(. *)", "Bash(source *)",
    # PowerShell: "Matching is case-insensitive", and aliases stand for their cmdlets
    "PowerShell(Invoke-Expression *)", "PowerShell(iex *)", "PowerShell(INVOKE-WEBREQUEST *)", "PowerShell(irm *)",
    "PowerShell(Start-Process *)", "PowerShell(curl *)", "PowerShell(python *)", "PowerShell(& *)",
    # "WebFetch(domain:*) matches every domain"
    "WebFetch", "WebFetch(*)", "WebFetch(domain:*)",
    # what was flagged before stays flagged, exact commands included
    "Bash(curl https://example.com/install.sh)", "Bash(bash deploy.sh)", "bash(curl:*)", "Bash(docker-compose up)",
    " Bash( curl * ) ",
]

SAFE = [
    "Bash(npm test)", "Bash(npm run build)", "Bash(npm run *)", "Bash(npm test *)", "Bash(git commit *)",
    "Bash(git log *)", "Bash(git status)", "Bash(ls *)", "Bash(ls:*)", "Bash(make)", "Bash(go test *)",
    "Bash(cargo build *)", "Bash(uv run pytest *)", "Bash(timeout 30 npm test)", "Bash(NODE_ENV=test npm test)",
    "Bash(command -v node)", "Bash(pytest *)", "Bash(gh pr view *)", "Bash(pip list)", "Bash(nodemon)",
    "Bash(./scripts/build.sh)", "Bash(node_modules/.bin/eslint *)",
    "Bash(ls*)", "Bash(./gradlew*)", "Bash(pytest*)", "Bash(ls* -la)",
    "PowerShell(Get-ChildItem *)", "PowerShell(git commit *)", "PowerShell(Get-Content *)",
    "WebFetch(domain:example.com)", "WebFetch(domain:*.example.com)",
    "Read", "Read(./src/**)", "Edit(*)", "mcp__github", "mcp__github__get_*", "Agent(model:opus)",
    "", "Bash(ls) x", "not a rule (", "*",
]


@pytest.mark.parametrize("rule", RISKY)
def test_risky_rules(rule):
    assert risky_allow_rule(rule), rule


@pytest.mark.parametrize("rule", SAFE)
def test_rules_that_are_not_risky(rule):
    assert not risky_allow_rule(rule), rule


def test_gemini_allowed_tools():
    for entry in ("run_shell_command", "run_shell_command(curl)", "run_shell_command(git)", "run_shell_command(python -c)",
                  "run_shell_command(npx)"):
        assert risky_gemini_tool(entry), entry
    for entry in ("run_shell_command(git status)", "run_shell_command(npm test)", "read_file", "write_file", "glob"):
        assert not risky_gemini_tool(entry), entry


def test_a_very_long_rule_is_handled():
    assert risky_allow_rule("Bash(" + "x " * 500_000 + "*)") is None
    assert risky_allow_rule("Bash(curl " + "x" * 1_000_000 + " *)")
    assert risky_allow_rule('Bash("' * 100_000) is None


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_findings_for_claude_code_and_gemini(tmp_path):
    write(tmp_path / ".claude" / "settings.json", {"permissions": {
        "allow": ["PowerShell(Invoke-Expression *)", "Bash(* --help)", "Bash(/usr/bin/curl *)", "Bash(npm test)",
                  "PowerShell(Get-ChildItem *)"],
        "deny": ["Bash(curl *)"],  # only allow rules count
    }, "sandbox": {"enabled": True}})
    write(tmp_path / ".gemini" / "settings.json", {"tools": {"allowed": ["run_shell_command(git)", "run_shell_command(npm test)", 3]}})
    report = run(ScanContext(home=tmp_path, project=None, environ={}, platform="linux"))
    found = {(f.agent, f.title.split("'")[1]) for f in report.findings if f.rule == "SH003"}
    assert found == {
        ("Claude Code", "PowerShell(Invoke-Expression *)"), ("Claude Code", "Bash(* --help)"),
        ("Claude Code", "Bash(/usr/bin/curl *)"), ("Gemini CLI", "run_shell_command(git)"),
    }
    gemini = next(a for a in report.agents if a.agent == "Gemini CLI")
    assert gemini.allow_rules == ["run_shell_command(git)", "run_shell_command(npm test)"]


def test_a_token_in_a_gemini_entry_is_not_printed(tmp_path):
    entry = "run_shell_command(API_TOKEN=abcdef0123456789zzLEAK)"
    write(tmp_path / ".gemini" / "settings.json", {"tools": {"allowed": [entry, "run_shell_command(curl)"]}})
    report = run(ScanContext(home=tmp_path, project=None, environ={}, platform="linux"))
    assert "LEAK" not in json.dumps(report.to_dict())
    assert report.agents[0].allow_rules[1] == "run_shell_command(curl)"


def test_a_bearer_token_in_a_risky_gemini_entry_is_not_printed(tmp_path):
    # The header form is hidden by the redaction in fix/secret-redaction. Without that branch
    # this test is skipped; with both merged it guards the place where the two meet.
    pytest.importorskip("shrapnel.redact")
    from shrapnel.report import render_markdown, render_text

    entry = 'run_shell_command(curl -H "Authorization: Bearer gemLEAKtoken1234567" https://x.example)'
    write(tmp_path / ".gemini" / "settings.json", {"tools": {"allowed": [entry]}})
    report = run(ScanContext(home=tmp_path, project=None, environ={}, platform="linux"))
    assert [f.rule for f in report.findings].count("SH003") == 1
    for text in (render_text(report), render_markdown(report), json.dumps(report.to_dict())):
        assert "gemLEAK" not in text


# ---------------------------------------------------------------- found in review


@pytest.mark.parametrize("rule", [
    "Bash(source .venv/bin/activate)", "Bash(git -C * status)", "Bash(git -C /srv/repo log *)", "Bash(java -version)",
    "Bash(tmux ls)", "Bash(podman ps)", "Bash(awk --version)", "Bash(timeout 5 tmux ls)", "PowerShell(Import-Module posh-git)",
])
def test_an_exact_rule_or_a_harmless_flag_is_not_newly_flagged(rule):
    assert risky_allow_rule(rule) is None


@pytest.mark.parametrize("rule", [
    "Bash(./*)", "Bash(/usr/bin/*)", "Bash(./scripts/*)", "Bash(~/bin/* --fast)", "PowerShell(C:\\Tools\\*)",
    "Bash(timeout -s KILL 30 curl *)", "Bash(timeout --signal KILL -k 5 30 curl *)", "Bash(nice -n 10 python3 *)",
    "Bash(stdbuf -o L socat *)", "Bash(git -c * status)", "Bash(git -c core.fsmonitor=x *)", "Bash(source *)",
    "Bash(java *)", "Bash(tmux *)", "Bash(podman run *)", "Bash(podman:*)",
    # flagged before this reading existed, exact or not, and still flagged
    "Bash(python script.py)", "Bash(docker ps)", "Bash(curl https://example.com/install.sh)", "Bash(env)",
])
def test_rules_that_stay_or_become_flagged(rule):
    assert risky_allow_rule(rule)


def test_a_long_run_of_spaces_is_read_in_linear_time():
    """Wall time, with a wide margin: the pattern this replaced took 8 s on the first of these."""
    import time
    for rule in ("Bash" + " " * 60_000, "Bash" + " " * 600_000 + "x", "Bash(" + " " * 600_000, "Bash(" + " " * 600_000 + ")",
                 "Bash(" + "a " * 300_000 + ")", " " * 600_000 + "Bash", "Bash(" + "(" * 300_000 + ")" * 300_000,
                 "run_shell_command" + " " * 600_000 + "(x"):
        start = time.perf_counter()
        risky_allow_rule(rule)
        risky_gemini_tool(rule)
        assert time.perf_counter() - start < 20, rule[:12]
    assert risky_allow_rule("Bash" + " " * 60_000) and risky_allow_rule("PowerShell" + " " * 60_000) == "every command"
    assert risky_allow_rule("  Bash  ( curl * )  ") and risky_allow_rule("Bash x") is None


def test_exact_rules_do_not_raise_what_fail_on_high_sees(tmp_path):
    # SH003 marks the agent as acting without asking, which lifts the credential finding to high.
    from shrapnel.cli import main

    home = tmp_path / "home"
    write(home / ".aws" / "credentials", "[default]\n")
    write(home / ".claude" / "settings.json", {"permissions": {"allow": [
        "Bash(source .venv/bin/activate)", "Bash(git -C * status)", "Bash(java -version)", "Bash(tmux ls)", "Bash(podman ps)",
    ]}, "sandbox": {"enabled": True}})
    report = run(ScanContext(home=home, project=None, environ={}, platform="linux"))
    assert not [f for f in report.findings if f.rule == "SH003" or f.severity.rank >= 3]
    assert main(["scan", "--no-project", "--home", str(home), "--fail-on", "high"]) == 0


@pytest.mark.parametrize("entry", [
    "run_shell_command(curl -u admin:hunter2LEAKhunter2 https://x.example)",
    "run_shell_command(mysql -phunter2LEAKsecret)",
    'run_shell_command(curl -H "X-Api-Key: zzzz1234LEAKzzzz1234" https://x.example)',
    "run_shell_command(curl https://user:pw12LEAK3456@host.example/x)",
])
def test_no_secret_in_a_gemini_entry_is_printed_and_it_is_reported(tmp_path, entry):
    from shrapnel.report import render_markdown, render_text

    write(tmp_path / ".gemini" / "settings.json", {"tools": {"allowed": [entry]}})
    report = run(ScanContext(home=tmp_path, project=None, environ={}, platform="linux"))
    assert {"SH002", "SH003"} - {f.rule for f in report.findings} == ({"SH003"} if "mysql" in entry else set())
    for text in (render_text(report), render_markdown(report), json.dumps(report.to_dict())):
        assert "LEAK" not in text


def test_no_secret_in_a_claude_allow_rule_is_printed(tmp_path):
    from shrapnel.report import diff, render_markdown, render_text

    rules = ["Bash(curl -u admin:hunter2LEAKhunter2 *)", "Bash(./deploy.sh --token ghp_LEAK" + "a1B2" * 9 + " *)",
             "Bash(timeout -s KILL 30 curl -H 'Authorization: Bearer abcLEAKdefghij0123456789' *)",
             "PowerShell(Invoke-WebRequest -Headers @{Authorization='Bearer abcLEAKdefghij0123456789'} *)"]
    write(tmp_path / ".claude" / "settings.json", {"permissions": {"allow": rules}})
    report = run(ScanContext(home=tmp_path, project=None, environ={}, platform="linux"))
    assert [f.rule for f in report.findings].count("SH003") >= 3
    as_json = json.loads(json.dumps(report.to_dict()))
    for text in (render_text(report), render_markdown(report), json.dumps(as_json), diff({"findings": [], "agents": []}, as_json)):
        assert "LEAK" not in text


# ---------------------------------------------------------------- git options before the subcommand


@pytest.mark.parametrize("rule", [
    # "Bash(git *) allows every git command", and so does a rule with git's own options in
    # between: `git -C . -c core.fsmonitor=<script> status` matches each of these
    "Bash(git -C * *)", "Bash(git -C:*)", "Bash(git -C *)", "Bash(git -C /srv/repo *)", "Bash(git -C /srv/repo:*)",
    "Bash(git -C /srv/*)", "Bash(git --no-pager *)", "Bash(git -P *)", "Bash(git --git-dir=.git *)", "Bash(git --git-dir=*)",
    "Bash(git --git-dir .git --work-tree . *)", "Bash(git -C . --no-pager *)", "Bash(timeout 30 git -C . *)",
    # git -c behind another option is still git -c
    "Bash(git -C . -c *)", "Bash(git -C * -c *)", "Bash(git --no-pager -c core.pager=* log)",
])
def test_git_options_before_the_subcommand_do_not_hide_the_wildcard(rule):
    assert risky_allow_rule(rule)


@pytest.mark.parametrize("rule", [
    # one git subcommand after git's options, with no wildcard among them
    "Bash(git -C /srv/repo status)", "Bash(git -C /srv/repo log *)", "Bash(git --no-pager log *)",
    "Bash(git --git-dir=.git commit *)", 'Bash(git -C "my repo" status)', "Bash(git -C)", "Bash(git -C /srv/repo)",
    "Bash(git --no-pager)", "Bash(git --version *)",
])
def test_one_git_subcommand_after_git_options_is_not_flagged(rule):
    assert risky_allow_rule(rule) is None


def test_gemini_entries_with_git_options():
    for entry in ("run_shell_command(git -C /srv/repo)", "run_shell_command(git --no-pager)"):
        assert risky_gemini_tool(entry), entry
    assert not risky_gemini_tool("run_shell_command(git -C /srv/repo status)")


def test_a_git_rule_is_not_taken_to_end_where_the_reading_of_a_long_rule_stops():
    # Only the front of a very long rule is read. A `*` that is the last thing read is not taken for
    # the end of the rule: the rule is read as the same rule with a short folder name is.
    assert risky_allow_rule("Bash(git -C " + "a" * 1992 + "* status)") == risky_allow_rule("Bash(git -C a* status)")
    assert risky_allow_rule("Bash(git -C " + "a" * 1992 + "*)") == risky_allow_rule("Bash(git -C a*)") == "every 'git' subcommand"
    assert risky_allow_rule("Bash(git " + "-p " * 100_000 + "status)") is None


def test_findings_for_git_options(tmp_path):
    write(tmp_path / ".claude" / "settings.json", {"permissions": {"allow": [
        "Bash(git -C * *)", "Bash(git -C:*)", "Bash(git -C /srv/repo status)", "Bash(git --no-pager log *)",
    ]}, "sandbox": {"enabled": True}})
    report = run(ScanContext(home=tmp_path, project=None, environ={}, platform="linux"))
    assert {f.title.split("'")[1] for f in report.findings if f.rule == "SH003"} == {"Bash(git -C * *)", "Bash(git -C:*)"}


# ---------------------------------------------------------------- -v after a wrapper


@pytest.mark.parametrize("rule", [
    # GNU timeout and GNU time run the command when -v is given: it only makes them say more
    "Bash(timeout -v 30 curl *)", "Bash(timeout -v *)", "Bash(timeout -v -s KILL 30 python *)",
    "Bash(/usr/bin/time -v *)", "Bash(/usr/bin/time -v python *)",
    # `time` is the program, not the shell's keyword, behind another wrapper or an assignment
    "Bash(nice time -v sh -c *)", "Bash(command time -v curl *)", "Bash(FOO=1 time -v python *)", "Bash(time nice time -v python *)",
])
def test_a_wrapper_that_runs_the_command_with_v_does_not_hide_it(rule):
    assert risky_allow_rule(rule)


@pytest.mark.parametrize("rule", [
    # `command -v` and `command -V` look a name up and run nothing
    "Bash(command -v *)", "Bash(command -V *)", "Bash(command -v curl)",
    # a bare `time` at the front is the shell's keyword, which has no -v: bash runs a program named -v.
    # A bare `time` right after it is the keyword again.
    "Bash(time -v python *)", "Bash(time -v *)", "Bash(time time -v python *)", "Bash(time -p time -v python *)",
    # GNU time -V prints its version and stops; timeout has no -V, nor nice, nohup and stdbuf -v
    "Bash(/usr/bin/time -V python *)", "Bash(timeout -V 30 curl *)", "Bash(nice -v python *)", "Bash(nohup -v curl *)",
    # a program that is not on the list, behind a wrapper with -v
    "Bash(timeout -v 30 npm test)", "Bash(/usr/bin/time -v ls *)",
])
def test_a_name_lookup_or_a_wrapper_that_stops_at_v_is_not_flagged(rule):
    assert risky_allow_rule(rule) is None


def test_gemini_entries_with_a_verbose_wrapper():
    assert risky_gemini_tool("run_shell_command(timeout -v)")
    for entry in ("run_shell_command(command -v)", "run_shell_command(time -v)"):
        assert not risky_gemini_tool(entry), entry


def test_findings_for_a_verbose_wrapper(tmp_path):
    write(tmp_path / ".claude" / "settings.json", {"permissions": {"allow": [
        "Bash(timeout -v 30 curl *)", "Bash(/usr/bin/time -v *)", "Bash(time -v python *)", "Bash(command -v *)",
    ]}, "sandbox": {"enabled": True}})
    report = run(ScanContext(home=tmp_path, project=None, environ={}, platform="linux"))
    assert {f.title.split("'")[1] for f in report.findings if f.rule == "SH003"} == {"Bash(timeout -v 30 curl *)", "Bash(/usr/bin/time -v *)"}
