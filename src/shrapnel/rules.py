"""Rule identifiers. Each finding names one, so users can look it up or suppress it."""

RULES: dict[str, str] = {
    "SH001": "Agent acts without asking the owner",
    "SH002": "Literal credential in an agent config file",
    "SH003": "Allow rule that approves arbitrary code or network access",
    "SH004": "Repository can start MCP servers without review",
    "SH005": "Hook runs a command with the owner's rights",
    "SH006": "MCP server tools run without asking",
    "SH007": "Shell commands are not confined by a sandbox",
    "SH008": "Unrestricted network access from the agent",
    "SH009": "Credential files the agent can read",
    "SH010": "Secret-named environment variables the agent inherits",
    "SH011": "Write access outside the project",
    "SH012": "MCP server lets the agent send, pay, delete or change code without asking",
    "SH013": "MCP server lets the agent send, pay, delete or change code after asking",
    "SH014": "Plugin runs hook commands",
    "SH015": "Config file could not be read, so the report is incomplete",
    "SH016": "Environment variable moves an agent's config, so two places were scanned",
}
