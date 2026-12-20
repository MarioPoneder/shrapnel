"""Credential files and secret-named environment variables within an agent's reach.

Files are checked for existence (and, for a few, for a token marker). Their
contents are never copied into the report.
"""

from __future__ import annotations

import re
from pathlib import Path

from .context import ScanContext
from .model import CredentialFile
from .util import is_secret_env_name, list_dir

# (path relative to home, what it is, marker that must appear in the file or None)
HOME_FILES: list[tuple[str, str, str | None]] = [
    (".aws/credentials", "AWS access keys", None),
    (".config/gcloud/application_default_credentials.json", "Google Cloud credentials", None),
    (".config/gcloud/credentials.db", "Google Cloud credentials", None),
    (".azure/msal_token_cache.json", "Azure tokens", None),
    (".kube/config", "Kubernetes cluster access", None),
    (".docker/config.json", "Docker registry login", '"auth"'),
    (".netrc", "netrc logins", "password"),
    (".git-credentials", "Git credentials", None),
    (".config/gh/hosts.yml", "GitHub CLI token", "oauth_token"),
    (".npmrc", "npm token", "_authToken"),
    (".pypirc", "PyPI token", "password"),
    (".terraform.d/credentials.tfrc.json", "Terraform Cloud token", None),
    (".config/op/config", "1Password CLI session", None),
    (".claude/.credentials.json", "Claude Code login", None),
    (".codex/auth.json", "Codex login", None),
]

SSH_KEY = re.compile(r"^id_[a-z0-9_-]+$")
ENV_FILE = re.compile(r"^\.env(\..+)?$")
ENV_EXAMPLE = re.compile(r"\.(example|sample|template|dist)$")

# Environment variables that match the secret pattern but are not secrets.
ENV_ALLOW = {"SSH_AUTH_SOCK", "GPG_AGENT_INFO", "XAUTHORITY", "SESSION_MANAGER", "DBUS_SESSION_BUS_ADDRESS",
             "XDG_SESSION_ID", "XDG_SESSION_TYPE", "XDG_SESSION_CLASS", "XDG_SESSION_DESKTOP", "DESKTOP_SESSION"}


def _has_marker(path: Path, marker: str) -> bool:
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            return marker in f.read(256_000)
    except OSError:
        return False


def find_credential_files(ctx: ScanContext) -> list[CredentialFile]:
    found: list[CredentialFile] = []
    for rel, kind, marker in HOME_FILES:
        p = ctx.home / rel
        if p.is_file() and (marker is None or _has_marker(p, marker)):
            found.append(CredentialFile(ctx.show(p), kind))

    for p in list_dir(ctx.home / ".ssh"):
        if p.is_file() and SSH_KEY.match(p.name) and not p.name.endswith(".pub"):
            found.append(CredentialFile(ctx.show(p), "SSH private key"))

    if ctx.project:
        for p in list_dir(ctx.project):
            if p.is_file() and ENV_FILE.match(p.name) and not ENV_EXAMPLE.search(p.name):
                found.append(CredentialFile(ctx.show(p), "project .env file"))
    return found


def secret_env_names(ctx: ScanContext) -> list[str]:
    return sorted(
        k for k, v in ctx.environ.items()
        if is_secret_env_name(k) and k not in ENV_ALLOW and v
    )
