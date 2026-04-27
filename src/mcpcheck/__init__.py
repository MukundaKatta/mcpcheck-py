"""mcpcheck -- lint MCP config files for Claude Desktop, Cursor, Cline, Windsurf, Zed.

Python port of @mukundakatta/mcpcheck.

Public surface:

    from mcpcheck import lint, lint_source, Issue, LintResult, CLIENT_PATHS
"""

from .clients import CLIENT_PATHS, known_clients, paths_for_client
from .core import Issue, LintResult, lint, lint_source

__version__ = "0.1.0"
VERSION = __version__

__all__ = [
    "CLIENT_PATHS",
    "Issue",
    "LintResult",
    "VERSION",
    "known_clients",
    "lint",
    "lint_source",
    "paths_for_client",
]
