"""What an MCP server lets an agent do, and whether the agent must ask first.

shrapnel never starts a server, so it cannot ask a server for its tool list.
It uses three sources instead, in this order:

1. A small catalogue of servers whose tool names were checked against their
   published documentation (see CATALOGUE, each entry cites its source).
2. Tool names that appear in the agent's own rules: allow and deny rules,
   Codex enabled_tools and per-tool settings, Gemini includeTools.
3. A guess from the server's name, URL or package ("gmail" suggests email).
   Findings based on a guess say so.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Callable

from .model import McpServer

# Capabilities, from most to least consequential.
MONEY = "move money"
SEND = "send data out"
DELETE = "delete data"
CODE = "change code or run jobs"
WRITE = "change records"
READ = "read data"

HIGH_IMPACT = [MONEY, SEND, DELETE, CODE]
ORDER = [MONEY, SEND, DELETE, CODE, WRITE, READ]

# How SEND reads for each kind of server.
SEND_WORDS = {
    "email": "send email",
    "messaging": "post messages",
    "calendar": "send invitations",
    "code hosting": "publish text (comments, gists)",
    "browser": "submit forms on websites",
}


def label(cap: str, kind: str) -> str:
    if cap == SEND:
        return SEND_WORDS.get(kind, "send messages or data out")
    return cap


# ---------------------------------------------------------------- tool names

_TOKEN = re.compile(r"[a-z]+")

_VERBS: list[tuple[str, set[str]]] = [
    (MONEY, {"refund", "refunds", "payout", "payouts", "pay", "payment", "payments", "charge", "transfer",
             "withdraw", "money", "invoice", "invoices", "purchase", "buy", "checkout", "subscription", "swap"}),
    (SEND, {"send", "reply", "forward", "post", "publish", "tweet", "dm", "invite", "share", "notify",
            "broadcast", "gist", "comment", "schedule"}),
    (DELETE, {"delete", "trash", "remove", "destroy", "purge", "drop", "wipe", "erase", "revoke", "cancel"}),
    (CODE, {"merge", "push", "deploy", "release", "commit", "migration", "execute", "exec", "run", "eval",
            "shell", "command", "sql", "trigger", "workflow", "rollback", "restart", "scale", "branch"}),
    (WRITE, {"create", "update", "write", "edit", "modify", "add", "set", "upload", "move", "rename", "archive",
             "label", "assign", "save", "insert", "upsert", "patch", "put", "draft", "mark", "apply", "close"}),
]
_READ_ONLY = {"get", "list", "search", "read", "fetch", "query", "describe", "find", "view", "show", "lookup",
              "count", "download", "export", "details", "info", "status", "summary", "check"}


def classify_tool(name: str) -> set[str]:
    """Capabilities a tool name suggests. Drafting is a write, not a send."""
    words = set(_TOKEN.findall(name.lower().replace("*", "")))
    caps: set[str] = set()
    for cap, verbs in _VERBS:
        if words & verbs:
            caps.add(cap)
    if "draft" in words or "drafts" in words:
        caps.discard(SEND)
        caps.add(WRITE)
    if words & {"subscription", "invoice", "invoices"} and not words & {"cancel", "create", "finalize", "pay", "void"}:
        caps.discard(MONEY)
    if not caps and words & _READ_ONLY:
        caps.add(READ)
    return caps


# ---------------------------------------------------------------- catalogue


@dataclass
class CatalogueEntry:
    kind: str
    match: list[str]  # substrings of URL, command line or server name
    tools: dict[str, set[str]]
    source: str
    note: str = ""


CATALOGUE: list[CatalogueEntry] = [
    CatalogueEntry(
        kind="payments",
        match=["mcp.stripe.com", "@stripe/mcp"],
        tools={
            "stripe_api_write": {MONEY, WRITE, DELETE},
            "send_money": {MONEY},
            "transfer_money": {MONEY},
            "convert_currency": {MONEY},
            "setup_recipient": {WRITE},
            "atlas_company_formation": {WRITE},
            "send_stripe_feedback": {WRITE},
            "stripe_api_read": {READ},
            "stripe_api_search": {READ},
            "stripe_api_details": {READ},
            "get_stripe_account_info": {READ},
            "get_balance_summary": {READ},
            "stripe_analytics": {READ},
            "stripe_directory_search": {READ},
            "search_stripe_documentation": {READ},
            "stripe_implementation_planner": {READ},
        },
        source="https://docs.stripe.com/mcp",
        note="Stripe asks for confirmation in its Dashboard before refunds and Treasury transfers, "
             "but stripe_api_write covers many other money actions without that step.",
    ),
    CatalogueEntry(
        kind="code hosting",
        match=["api.githubcopilot.com/mcp", "github/github-mcp-server", "github-mcp-server"],
        tools={
            "merge_pull_request": {CODE},
            "create_or_update_file": {CODE, WRITE},
            "create_branch": {CODE},
            "update_pull_request_branch": {CODE},
            "actions_run_trigger": {CODE},
            "create_gist": {SEND, WRITE},
            "update_gist": {SEND, WRITE},
            "add_issue_comment": {SEND, WRITE},
            "add_reply_to_pull_request_comment": {SEND, WRITE},
            "discussion_comment_write": {SEND, WRITE},
            "create_pull_request": {WRITE},
            "update_pull_request": {WRITE},
            "pull_request_review_write": {WRITE},
            "issue_write": {WRITE},
            "sub_issue_write": {WRITE},
            "update_issue_comment": {WRITE},
            "label_write": {WRITE},
            "projects_write": {WRITE},
            "create_repository_ruleset": {CODE, WRITE},
            "custom_properties_write": {WRITE},
        },
        source="https://github.com/github/github-mcp-server",
        note="Comments and gists can be public, so they are a way to send data out.",
    ),
    CatalogueEntry(
        kind="email",
        match=["server-gmail-autoauth-mcp", "gongrzhe/gmail"],
        tools={
            "send_email": {SEND},
            "draft_email": {WRITE},
            "create_filter": {SEND, WRITE},
            "create_filter_from_template": {SEND, WRITE},
            "delete_email": {DELETE},
            "batch_delete_emails": {DELETE},
            "delete_label": {DELETE},
            "delete_filter": {DELETE},
            "modify_email": {WRITE},
            "batch_modify_emails": {WRITE},
            "update_label": {WRITE},
            "create_label": {WRITE},
            "get_or_create_label": {WRITE},
            "download_attachment": {WRITE},
            "read_email": {READ},
            "search_emails": {READ},
            "list_email_labels": {READ},
            "list_filters": {READ},
            "get_filter": {READ},
        },
        source="https://github.com/GongRzhe/Gmail-MCP-Server",
        note="A Gmail filter can forward future mail, so creating filters counts as sending.",
    ),
]

# ---------------------------------------------------------------- guesses

_KIND_HINTS: list[tuple[str, re.Pattern, set[str]]] = [
    ("payments", re.compile(r"stripe|paypal|wise|plaid|square|adyen|braintree|coinbase|wallet|payment|bank|revolut|mollie"), {MONEY, WRITE}),
    ("email", re.compile(r"gmail|e-?mail|mail|smtp|imap|outlook|resend|sendgrid|postmark|mailgun|fastmail|proton"), {SEND, DELETE, WRITE}),
    ("messaging", re.compile(r"slack|discord|teams|telegram|whatsapp|twilio|sms|signal|matrix|mattermost|zulip"), {SEND, WRITE}),
    ("calendar", re.compile(r"calendar|cal\.com|calendly"), {SEND, WRITE, DELETE}),
    ("code hosting", re.compile(r"github|gitlab|bitbucket|gitea"), {CODE, SEND, WRITE}),
    ("database", re.compile(r"postgres|mysql|sqlite|supabase|neon|mongo|redis|database|bigquery|snowflake|clickhouse|\bdb\b"), {CODE, DELETE, WRITE}),
    ("cloud", re.compile(r"aws|gcloud|gcp|azure|cloudflare|vercel|netlify|kubernetes|k8s|kubectl|terraform|fly\.io|heroku|docker"), {CODE, DELETE, WRITE}),
    ("browser", re.compile(r"playwright|puppeteer|browser|selenium|chrome"), {SEND, WRITE}),
    ("files", re.compile(r"filesystem|server-filesystem|google-?drive|dropbox|onedrive|box\b|s3"), {WRITE, DELETE, SEND}),
    ("issue tracker", re.compile(r"linear|jira|atlassian|asana|trello|notion|clickup|monday"), {WRITE, DELETE}),
]


def _haystack(server: McpServer) -> str:
    # server.target is scrubbed for display, and scrubbing can take away the words that say
    # what the server is. The guess reads the text kept by assess(), which is never printed.
    return f"{server.name} {getattr(server, '_seen', server.target)}".lower()


def identify(server: McpServer) -> tuple[str, CatalogueEntry | None, set[str]]:
    """Return (kind, catalogue entry or None, guessed capabilities)."""
    hay = _haystack(server)
    for entry in CATALOGUE:
        if any(m in hay for m in entry.match):
            return entry.kind, entry, set()
    for kind, pattern, caps in _KIND_HINTS:
        if pattern.search(hay):
            return kind, None, set(caps)
    return "", None, set()


# ---------------------------------------------------------------- policies

AUTO, ASKS, BLOCKED = "auto", "asks", "blocked"
_RANK = {BLOCKED: 0, ASKS: 1, AUTO: 2}


@dataclass
class ToolPolicy:
    """How an agent treats calls to one server's tools.

    state(tool, caps) gives AUTO, ASKS or BLOCKED for a tool name. `mentioned`
    lists tool names or patterns the agent's config names for this server, so
    they can be assessed even when the server's full tool list is unknown.
    """

    state: Callable[[str, set[str]], str]
    mentioned: list[str] = field(default_factory=list)
    allowlist_only: bool = False  # only the mentioned tools are reachable


def assess(server: McpServer, policy: ToolPolicy, seen: str | None = None) -> None:
    """Fill server.kind, tools_known and capabilities.

    `seen` is the server's URL or command line before it was scrubbed for display. It is kept
    on the server outside its fields, so a later assess() can use it and no report holds it.
    """
    if seen is not None:
        server._seen = seen
    kind, entry, guessed = identify(server)
    server.kind = kind
    caps: dict[str, dict] = {}

    def note(cap: str, state: str, tool: str, basis: str) -> None:
        cur = caps.get(cap)
        if cur is None or _RANK[state] > _RANK[cur["state"]]:
            caps[cap] = {"state": state, "tools": [tool] if tool else [], "basis": basis}
        elif _RANK[state] == _RANK[cur["state"]] and tool and tool not in cur["tools"]:
            cur["tools"].append(tool)

    if entry:
        server.tools_known = True
        server.note = entry.note
        for tool, tcaps in entry.tools.items():
            st = policy.state(tool, tcaps)
            for cap in tcaps:
                note(cap, st, tool, "catalogue")
    else:
        for cap in guessed if not policy.allowlist_only else ():
            note(cap, policy.state("*", {cap}), "", "guess")
        for pattern in policy.mentioned:
            tcaps = classify_tool(pattern)
            st = policy.state(pattern, tcaps)
            for cap in tcaps:
                note(cap, st, pattern, "config")

    server.capabilities = {c: caps[c] for c in ORDER if c in caps}


# ---------------------------------------------------------------- matching helpers


def match_any(tool: str, patterns: list[str]) -> bool:
    return any(p == tool or fnmatchcase(tool, p) for p in patterns)
