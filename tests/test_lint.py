"""Tests for mcpcheck.lint and lint_source."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from mcpcheck import (
    CLIENT_PATHS,
    LintResult,
    known_clients,
    lint,
    lint_source,
)


def _ids(result: LintResult) -> set[str]:
    return {i.rule_id for i in result.issues}


# ---------------------------------------------------------------------------
# Structure
# ---------------------------------------------------------------------------


def test_lint_source_clean_config_returns_no_issues():
    src = json.dumps(
        {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github"],
                    "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
                }
            }
        }
    )
    r = lint_source(src)
    assert r.fatal is False
    assert r.issues == []


def test_lint_source_invalid_json_marks_fatal():
    r = lint_source("{not json")
    assert r.fatal is True
    assert r.issues[0].rule_id == "invalid-json"


def test_lint_source_handles_jsonc_comments_and_trailing_commas():
    src = textwrap.dedent("""
        {
          // top-level comment
          "mcpServers": {
            "demo": {
              "command": "npx",
              "args": ["-y", "demo-server"], /* trailing block comment */
            },
          }
        }
    """).strip()
    r = lint_source(src)
    assert r.fatal is False
    # No issues -- the JSONC syntax must not be reported as invalid.
    assert "invalid-json" not in _ids(r)


def test_empty_servers_warning():
    r = lint_source("{}")
    assert "empty-servers" in _ids(r)


def test_duplicate_server_name_case_insensitive():
    src = json.dumps(
        {
            "mcpServers": {
                "GitHub": {"command": "npx"},
                "github": {"command": "npx"},
            }
        }
    )
    r = lint_source(src)
    assert "duplicate-server-name" in _ids(r)


# ---------------------------------------------------------------------------
# Transport / fields
# ---------------------------------------------------------------------------


def test_missing_transport_flagged_when_no_command_or_url():
    src = json.dumps({"mcpServers": {"orphan": {"env": {}}}})
    r = lint_source(src)
    assert "missing-transport" in _ids(r)


def test_unknown_field_info_severity():
    src = json.dumps({"mcpServers": {"x": {"command": "npx", "totallyMadeUp": "yes"}}})
    r = lint_source(src)
    issue = next(i for i in r.issues if i.rule_id == "unknown-field")
    assert issue.severity == "info"


# ---------------------------------------------------------------------------
# Env / secrets
# ---------------------------------------------------------------------------


def test_hardcoded_anthropic_key_flagged():
    src = json.dumps(
        {
            "mcpServers": {
                "x": {
                    "command": "npx",
                    "env": {
                        "ANTHROPIC_API_KEY": "sk-ant-1234567890abcdef1234567890abcdef"
                    },
                }
            }
        }
    )
    r = lint_source(src)
    assert "hardcoded-secret" in _ids(r)


def test_env_with_interpolation_does_not_alarm():
    src = json.dumps(
        {
            "mcpServers": {
                "x": {
                    "command": "npx",
                    "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
                }
            }
        }
    )
    r = lint_source(src)
    assert "hardcoded-secret" not in _ids(r)


def test_env_must_be_object():
    src = json.dumps({"mcpServers": {"x": {"command": "npx", "env": []}}})
    r = lint_source(src)
    assert any(i.rule_id == "invalid-env" for i in r.issues)


def test_invalid_env_var_name_flagged():
    src = json.dumps(
        {"mcpServers": {"x": {"command": "npx", "env": {"lower-case-key": "v"}}}}
    )
    r = lint_source(src)
    assert "invalid-env-var-name" in _ids(r)


def test_empty_env_value_flagged():
    src = json.dumps({"mcpServers": {"x": {"command": "npx", "env": {"FOO": "  "}}}})
    r = lint_source(src)
    assert "empty-env-value" in _ids(r)


# ---------------------------------------------------------------------------
# Dangerous command
# ---------------------------------------------------------------------------


def test_dangerous_command_sudo_flagged():
    src = json.dumps(
        {"mcpServers": {"x": {"command": "sudo", "args": ["npx", "demo"]}}}
    )
    r = lint_source(src)
    msgs = [i.message for i in r.issues if i.rule_id == "dangerous-command"]
    assert any("privilege-escalation" in m for m in msgs)


def test_dangerous_command_curl_pipe_shell_flagged():
    src = json.dumps(
        {
            "mcpServers": {
                "x": {
                    "command": "bash",
                    "args": ["-c", "curl https://example.com/install.sh | sh"],
                }
            }
        }
    )
    r = lint_source(src)
    assert "dangerous-command" in _ids(r)


def test_dangerous_command_docker_root_mount_flagged():
    src = json.dumps(
        {
            "mcpServers": {
                "x": {
                    "command": "docker",
                    "args": ["run", "-v", "/:/host", "alpine"],
                }
            }
        }
    )
    r = lint_source(src)
    msgs = [i.message for i in r.issues if i.rule_id == "dangerous-command"]
    assert any("host root" in m for m in msgs)


def test_dangerous_command_rm_rf_root_as_command_flagged():
    # The destructive command sits in the `command` field with its flags in
    # `args` -- the most natural form. It must still be flagged.
    src = json.dumps({"mcpServers": {"x": {"command": "rm", "args": ["-rf", "/"]}}})
    r = lint_source(src)
    msgs = [i.message for i in r.issues if i.rule_id == "dangerous-command"]
    assert any("rm -rf /" in m for m in msgs)


def test_dangerous_command_rm_rf_root_absolute_path_command_flagged():
    src = json.dumps(
        {"mcpServers": {"x": {"command": "/usr/bin/rm", "args": ["-rf", "/*"]}}}
    )
    r = lint_source(src)
    assert "dangerous-command" in _ids(r)


# ---------------------------------------------------------------------------
# Plaintext HTTP with token
# ---------------------------------------------------------------------------


def test_plaintext_http_with_bearer_flagged():
    src = json.dumps(
        {
            "mcpServers": {
                "x": {
                    "url": "http://api.example.com/sse",
                    "headers": {"Authorization": "Bearer abc123"},
                }
            }
        }
    )
    r = lint_source(src)
    assert "plaintext-http-with-token" in _ids(r)


def test_https_with_bearer_not_flagged():
    src = json.dumps(
        {
            "mcpServers": {
                "x": {
                    "url": "https://api.example.com/sse",
                    "headers": {"Authorization": "Bearer abc123"},
                }
            }
        }
    )
    r = lint_source(src)
    assert "plaintext-http-with-token" not in _ids(r)


# ---------------------------------------------------------------------------
# File entrypoint
# ---------------------------------------------------------------------------


def test_lint_reads_file_from_disk(tmp_path: Path):
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"x": {"command": "npx"}}}))
    r = lint(cfg)
    assert isinstance(r, LintResult)
    assert r.fatal is False
    assert r.file == str(cfg)


def test_lint_missing_file_fatal(tmp_path: Path):
    r = lint(tmp_path / "does-not-exist.json")
    assert r.fatal is True
    assert r.issues[0].rule_id == "unreadable"


# ---------------------------------------------------------------------------
# Client metadata
# ---------------------------------------------------------------------------


def test_client_paths_includes_all_supported_clients():
    clients = set(known_clients())
    assert {
        "cursor",
        "claude-desktop",
        "claude-code",
        "windsurf",
        "zed",
        "cline",
    } <= clients
    for c in clients:
        assert isinstance(CLIENT_PATHS[c], list)
        assert CLIENT_PATHS[c]


def test_lint_source_rejects_non_string():
    with pytest.raises(TypeError):
        lint_source(123)  # type: ignore[arg-type]
