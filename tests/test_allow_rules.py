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
