"""Rule implementations for mcpcheck-py.

Each rule takes a ``RuleContext`` and returns a list of ``Issue``s. The
covered rules are the high-signal subset of the JS sibling's catalogue:
structure, missing transport, hardcoded secrets, dangerous commands,
plaintext HTTP with tokens, env validation, unknown fields.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, List, Optional

from .jsonc import locate_line


@dataclass
class Issue:
    """One lint issue."""

    rule_id: str
    severity: str  # "error" | "warning" | "info"
    message: str
    json_path: str = ""
    line: int = 1


@dataclass
class RuleContext:
    """Inputs every rule receives."""

    config: Any
    source: str
    file: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


SERVER_KEYS = ("mcpServers", "servers", "context_servers")
KNOWN_SERVER_FIELDS = frozenset(
    {
        "command",
        "args",
        "env",
        "url",
        "transport",
        "cwd",
        "headers",
        "disabled",
        "autoApprove",
        "alwaysAllow",
        "type",
        "description",
        "icon",
        "name",
        "x-mcpcheck-ignore",
    }
)

# Mirrors the JS regex: `${VAR}` or `$VAR` -- skips secret detection on values
# already using env-var substitution.
_ENV_INTERPOLATION = re.compile(r"\$\{[A-Z_][A-Z0-9_]*\}|\$[A-Z_][A-Z0-9_]*")


def _make_issue(ctx: RuleContext, **kwargs) -> Issue:
    issue = Issue(**kwargs)
    issue.line = locate_line(ctx.source, issue.json_path)
    return issue


def _servers_key(config: Any) -> str:
    if isinstance(config, dict):
        for k in SERVER_KEYS:
            if k in config:
                return k
    return SERVER_KEYS[0]


def _get_servers(config: Any) -> Optional[dict]:
    if not isinstance(config, dict):
        return None
    for k in SERVER_KEYS:
        v = config.get(k)
        if isinstance(v, dict):
            return v
    return None


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


def structure_rule(ctx: RuleContext) -> List[Issue]:
    issues: List[Issue] = []
    if not isinstance(ctx.config, dict):
        return issues
    present_key = next((k for k in SERVER_KEYS if k in ctx.config), None)
    key = _servers_key(ctx.config)
    if present_key is None:
        issues.append(
            _make_issue(
                ctx,
                rule_id="empty-servers",
                severity="warning",
                message=(
                    f"Config has no {' / '.join(repr(k) for k in SERVER_KEYS)} key. "
                    "Did you mean to add an MCP server?"
                ),
                json_path="",
            )
        )
        return issues
    raw = ctx.config[present_key]
    if not isinstance(raw, dict):
        issues.append(
            _make_issue(
                ctx,
                rule_id="empty-servers",
                severity="error",
                message=f"{key!r} must be an object keyed by server name.",
                json_path=key,
            )
        )
        return issues
    if not raw:
        issues.append(
            _make_issue(
                ctx,
                rule_id="empty-servers",
                severity="warning",
                message=f"{key!r} is empty. Remove the key or add at least one server.",
                json_path=key,
            )
        )
    # Duplicate name check (case-insensitive).
    seen: dict[str, str] = {}
    for name in raw:
        lower = name.lower()
        prev = seen.get(lower)
        if prev and prev != name:
            issues.append(
                _make_issue(
                    ctx,
                    rule_id="duplicate-server-name",
                    severity="warning",
                    message=(
                        f"Server name {name!r} collides with {prev!r} (case-insensitive). "
                        "Clients may resolve inconsistently."
                    ),
                    json_path=f"{key}.{name}",
                )
            )
        seen[lower] = name
    return issues


def transport_rule(ctx: RuleContext) -> List[Issue]:
    issues: List[Issue] = []
    servers = _get_servers(ctx.config)
    if not servers:
        return issues
    root = _servers_key(ctx.config)
    for name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        has_command = isinstance(srv.get("command"), str) and srv["command"]
        has_url = isinstance(srv.get("url"), str) and srv["url"]
        if not has_command and not has_url:
            issues.append(
                _make_issue(
                    ctx,
                    rule_id="missing-transport",
                    severity="warning",
                    message=(
                        f"Server {name!r} has neither 'command' (stdio) nor 'url' "
                        "(sse / streamable-http) -- the client won't know how to reach it."
                    ),
                    json_path=f"{root}.{name}",
                )
            )
    return issues


def unknown_field_rule(ctx: RuleContext) -> List[Issue]:
    issues: List[Issue] = []
    servers = _get_servers(ctx.config)
    if not servers:
        return issues
    root = _servers_key(ctx.config)
    for name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        for field in srv:
            if field not in KNOWN_SERVER_FIELDS:
                issues.append(
                    _make_issue(
                        ctx,
                        rule_id="unknown-field",
                        severity="info",
                        message=(
                            f"Server {name!r} has unknown field {field!r}. "
                            f"Known fields: {', '.join(sorted(KNOWN_SERVER_FIELDS))}."
                        ),
                        json_path=f"{root}.{name}.{field}",
                    )
                )
    return issues


# Subset of the JS secret patterns -- the ones that reliably fire on env values.
# Order matters: more-specific provider patterns (e.g. ``sk-ant-...``) come
# before the generic OpenAI ``sk-...`` so an Anthropic key isn't mislabeled.
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], Optional[re.Pattern[str]]]] = [
    ("Anthropic API key", re.compile(r"^sk-ant-[A-Za-z0-9_-]{20,}$"), None),
    (
        "OpenAI API key",
        re.compile(r"^sk-(?:proj-|svcacct-|admin-|live-)?[A-Za-z0-9_-]{20,}$"),
        None,
    ),
    ("Google AI API key", re.compile(r"^AIza[0-9A-Za-z_-]{30,}$"), None),
    (
        "GitHub personal token",
        re.compile(r"^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$"),
        None,
    ),
    ("GitHub fine-grained PAT", re.compile(r"^github_pat_[A-Za-z0-9_]{30,}$"), None),
    ("GitLab personal token", re.compile(r"^glpat-[A-Za-z0-9_-]{20,}$"), None),
    ("Slack bot token", re.compile(r"^xox[abp]-[0-9]+-[0-9]+-[A-Za-z0-9]+$"), None),
    ("AWS access key", re.compile(r"^AKIA[0-9A-Z]{16}$"), None),
    (
        "Stripe secret key",
        re.compile(r"^(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}$"),
        None,
    ),
    ("Hugging Face token", re.compile(r"^hf_[A-Za-z0-9]{30,}$"), None),
    ("npm access token", re.compile(r"^npm_[A-Za-z0-9]{36}$"), None),
]

_ENV_VAR_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")


def env_rule(ctx: RuleContext) -> List[Issue]:
    issues: List[Issue] = []
    servers = _get_servers(ctx.config)
    if not servers:
        return issues
    root = _servers_key(ctx.config)
    for name, srv in servers.items():
        if not isinstance(srv, dict) or "env" not in srv:
            continue
        path = f"{root}.{name}"
        env = srv["env"]
        if not isinstance(env, dict):
            issues.append(
                _make_issue(
                    ctx,
                    rule_id="invalid-env",
                    severity="error",
                    message=f"Server {name!r} 'env' must be an object.",
                    json_path=f"{path}.env",
                )
            )
            continue
        for key, value in env.items():
            envpath = f"{path}.env.{key}"
            if not isinstance(value, str):
                issues.append(
                    _make_issue(
                        ctx,
                        rule_id="invalid-env",
                        severity="error",
                        message=f"Server {name!r} env.{key} must be a string.",
                        json_path=envpath,
                    )
                )
                continue
            if not value.strip():
                issues.append(
                    _make_issue(
                        ctx,
                        rule_id="empty-env-value",
                        severity="warning",
                        message=f"Server {name!r} env.{key} is empty or whitespace.",
                        json_path=envpath,
                    )
                )
                continue
            if not _ENV_VAR_NAME_RE.match(key):
                issues.append(
                    _make_issue(
                        ctx,
                        rule_id="invalid-env-var-name",
                        severity="warning",
                        message=(
                            f"Server {name!r} env key {key!r} is not a valid POSIX env var name."
                        ),
                        json_path=envpath,
                    )
                )
            # Skip secret detection on values already using ${VAR} substitution.
            if _ENV_INTERPOLATION.search(value):
                continue
            for label, pattern, key_hint in _SECRET_PATTERNS:
                if not pattern.match(value.strip()):
                    continue
                if key_hint and not key_hint.search(key):
                    continue
                issues.append(
                    _make_issue(
                        ctx,
                        rule_id="hardcoded-secret",
                        severity="error",
                        message=(
                            f"Server {name!r} env.{key} looks like a hardcoded {label}. "
                            f"Use ${{{key}}} so the client substitutes from your shell."
                        ),
                        json_path=envpath,
                    )
                )
                break
    return issues


_PRIV_ESCALATION = frozenset({"sudo", "doas", "pkexec", "runas", "gosu", "su"})
_FETCHERS_RE = re.compile(r"\bcurl\b|\bwget\b|\biwr\b|Invoke-WebRequest")
_SHELL_PIPE_RE = re.compile(
    r"\|\s*(?:sh|bash|zsh|fish|ksh|dash|pwsh|powershell)\b|\|\s*iex\b"
)


def _basename(p: str) -> str:
    last = max(p.rfind("/"), p.rfind("\\"))
    return p[last + 1 :] if last >= 0 else p


def _is_root_mount(value: str, flag: str) -> bool:
    if flag == "--mount":
        return bool(re.search(r"(?:^|,)\s*(?:source|src)\s*=\s*/(?:,|$)", value))
    # `host:container[:opts]` form. Handle Windows drive letter.
    drive_match = re.match(r"^([A-Za-z]:)(.*)$", value)
    body = drive_match.group(2) if drive_match else value
    idx = body.find(":")
    host = body if idx == -1 else body[:idx]
    return host == "/"


def _has_sequence(args: list[str], seq: list[str]) -> bool:
    for i in range(len(args) - len(seq) + 1):
        if args[i : i + len(seq)] == seq:
            return True
    return False


def _detect_dangerous(command: str, args: list[str]) -> list[str]:
    out: list[str] = []
    joined = " ".join([command, *args])
    base = _basename(command)
    if base in _PRIV_ESCALATION:
        out.append(f"uses the privilege-escalation command {base!r}")
    if any(a in ("--unsafe-perm", "--allow-root", "--allow-run-as-root") for a in args):
        out.append("passes a 'run as root' flag")
    if _FETCHERS_RE.search(joined) and _SHELL_PIPE_RE.search(joined):
        out.append("pipes a remote fetch into a shell (RCE on every launch)")
    if base == "docker" or (args and args[0] == "docker"):
        if "--privileged" in args:
            out.append("runs docker with --privileged (drops kernel protections)")
        for i, a in enumerate(args):
            if a in ("-v", "--volume", "--mount") and i + 1 < len(args):
                val = args[i + 1]
                if isinstance(val, str) and _is_root_mount(val, a):
                    out.append(f"mounts the host root filesystem ({a} {val})")
            elif (
                a.startswith("-v=")
                or a.startswith("--volume=")
                or a.startswith("--mount=")
            ):
                flag, _, val = a.partition("=")
                if _is_root_mount(val, flag):
                    out.append(f"mounts the host root filesystem ({a})")
    # Include the command itself (by basename) so an invocation like
    # command="rm", args=["-rf", "/"] is caught, not only the case where
    # "rm" appears partway through the args list.
    tokens = [base, *args]
    if _has_sequence(tokens, ["rm", "-rf", "/"]) or _has_sequence(
        tokens, ["rm", "-rf", "/*"]
    ):
        out.append("contains an 'rm -rf /' sequence")
    return out


def dangerous_command_rule(ctx: RuleContext) -> List[Issue]:
    issues: List[Issue] = []
    servers = _get_servers(ctx.config)
    if not servers:
        return issues
    root = _servers_key(ctx.config)
    for name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        command = srv.get("command", "")
        args = srv.get("args", [])
        if not isinstance(command, str) or not command:
            continue
        if not isinstance(args, list):
            args = []
        args = [a for a in args if isinstance(a, str)]
        for finding in _detect_dangerous(command, args):
            issues.append(
                _make_issue(
                    ctx,
                    rule_id="dangerous-command",
                    severity="error",
                    message=(
                        f"Server {name!r} {finding}. An MCP client executes this on every load; "
                        "keep configs free of escalation and remote-shell pipes."
                    ),
                    json_path=f"{root}.{name}.command",
                )
            )
    return issues


def plaintext_http_with_token_rule(ctx: RuleContext) -> List[Issue]:
    issues: List[Issue] = []
    servers = _get_servers(ctx.config)
    if not servers:
        return issues
    root = _servers_key(ctx.config)
    for name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        url = srv.get("url", "")
        headers = srv.get("headers", {})
        if not isinstance(url, str) or not url.lower().startswith("http://"):
            continue
        if not isinstance(headers, dict):
            continue
        if any(_looks_like_auth_header(k, v) for k, v in headers.items()):
            issues.append(
                _make_issue(
                    ctx,
                    rule_id="plaintext-http-with-token",
                    severity="warning",
                    message=(
                        f"Server {name!r} sends a token over plaintext HTTP. Anyone on the "
                        "network path can read the bearer; switch to https://."
                    ),
                    json_path=f"{root}.{name}.url",
                )
            )
    return issues


def _looks_like_auth_header(key: object, value: object) -> bool:
    if not isinstance(key, str) or not isinstance(value, str):
        return False
    k = key.lower()
    if k == "authorization" and value.lower().startswith(
        ("bearer ", "basic ", "token ")
    ):
        return True
    if "token" in k or "api-key" in k or "apikey" in k:
        return bool(value.strip())
    return False


ALL_RULES: tuple[Callable[[RuleContext], List[Issue]], ...] = (
    structure_rule,
    transport_rule,
    unknown_field_rule,
    env_rule,
    dangerous_command_rule,
    plaintext_http_with_token_rule,
)
