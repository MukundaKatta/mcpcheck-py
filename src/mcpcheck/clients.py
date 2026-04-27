"""Pre-baked path sets for the supported MCP clients.

Mirrors @mukundakatta/mcpcheck/dist/cli-metadata.js so editor/CI integrations
can auto-discover configs without each one re-deriving the table.
"""

from __future__ import annotations

from typing import Optional

CLIENT_PATHS: dict[str, list[str]] = {
    "cursor": ["~/.cursor/mcp.json", "**/.cursor/mcp.json"],
    "claude-desktop": [
        "~/Library/Application Support/Claude/claude_desktop_config.json",
        "~/.config/Claude/claude_desktop_config.json",
        "~/AppData/Roaming/Claude/claude_desktop_config.json",
        "**/claude_desktop_config.json",
    ],
    "claude-code": [
        "~/.claude.json",
        "**/.claude/mcp.json",
        "**/.mcp.json",
        "**/mcp.json",
    ],
    "windsurf": [
        "~/.codeium/windsurf/mcp_config.json",
        "**/.codeium/windsurf/mcp_config.json",
    ],
    "zed": ["~/.config/zed/settings.json"],
    "cline": ["**/.cline/mcp.json", "**/cline_mcp_settings.json"],
}


def paths_for_client(name: str) -> Optional[list[str]]:
    """Return the path globs for a client name, or ``None`` if unknown."""
    return CLIENT_PATHS.get(name)


def known_clients() -> list[str]:
    """Return the supported client name list."""
    return list(CLIENT_PATHS.keys())
