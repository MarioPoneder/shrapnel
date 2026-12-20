"""Data model for a blast radius report.

Nothing in this model ever holds a secret value. Secrets are recorded by
name (an environment variable name, a config key, a file path) only.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


@dataclass
class McpServer:
    agent: str
    name: str
    scope: str  # user, project, local, managed
    source: str  # config file it came from
    transport: str  # stdio or http
    target: str  # command line or URL, secrets never included
    env_keys: list[str] = field(default_factory=list)
    inline_secret_keys: list[str] = field(default_factory=list)
    auto_approved: bool = False
    enabled: bool = True
    # What the server can do. Filled in by capabilities.assess().
    kind: str = ""  # e.g. "email", "payments"; empty when unknown
    tools_known: bool = False  # True when the tool list comes from the built-in catalogue
    # capability -> "auto" (runs without asking), "asks", or "blocked", with the tools behind it
    capabilities: dict[str, dict] = field(default_factory=dict)
    plugin: str = ""  # plugin that provides this server, if any
    note: str = ""  # catalogue note about this server


@dataclass
class Plugin:
    agent: str
    name: str  # name@marketplace
    enabled: bool
    path: str
    mcp_servers: list[str] = field(default_factory=list)
    hook_count: int = 0


@dataclass
class Hook:
    agent: str
    event: str
    command: str
    source: str


@dataclass
class AgentProfile:
    agent: str
    config_files: list[str] = field(default_factory=list)
    approval: str = "unknown"  # how the agent decides whether to ask the owner
    shell_sandbox: str = "unknown"  # what confines shell commands
    write_scope: list[str] = field(default_factory=list)
    network: str = "unknown"
    allow_rules: list[str] = field(default_factory=list)
    deny_rules: list[str] = field(default_factory=list)
    ask_rules: list[str] = field(default_factory=list)
    hooks: list[Hook] = field(default_factory=list)
    mcp_servers: list[McpServer] = field(default_factory=list)
    plugins: list[Plugin] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class Finding:
    rule: str
    severity: Severity
    agent: str
    title: str
    detail: str
    source: str = ""

    @property
    def key(self) -> str:
        """Stable identity used to diff two reports."""
        return f"{self.rule}|{self.agent}|{self.title}|{self.source}"


@dataclass
class CredentialFile:
    path: str
    kind: str


@dataclass
class UnreadableFile:
    """A config file that exists but could not be read or parsed."""

    path: str
    agent: str
    reason: str  # what went wrong and where; never text from the file


@dataclass
class Report:
    tool_version: str
    generated_at: str
    host: str
    project: str | None
    agents: list[AgentProfile] = field(default_factory=list)
    credential_files: list[CredentialFile] = field(default_factory=list)
    secret_env_names: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    # Not empty means the report is incomplete: what these files allow is unknown.
    unreadable: list[UnreadableFile] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        for f in d["findings"]:
            f["severity"] = f["severity"].value if isinstance(f["severity"], Severity) else f["severity"]
        return d

    def __post_init__(self) -> None:
        # The promise at the top of this file, enforced once for everything a report holds. A
        # token can sit where no reader looks for one: a server name, a hook's event name, a
        # setting that should have been a keyword. A sandbox setting can be a whole command line.
        from .redact import hide_token_shapes, scrub_text

        hide_token_shapes(self)
        for agent in self.agents:
            agent.shell_sandbox = scrub_text(agent.shell_sandbox)
