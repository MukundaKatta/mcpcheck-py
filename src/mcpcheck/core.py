"""Public entrypoints for mcpcheck-py: ``lint`` and ``lint_source``."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Union

from .jsonc import parse_jsonc
from .rules import ALL_RULES, Issue, RuleContext


@dataclass
class LintResult:
    """Result of a single-file lint."""

    file: str
    fatal: bool = False
    issues: List[Issue] = field(default_factory=list)


def lint_source(source: str, *, file: str = "<inline>") -> LintResult:
    """Lint an in-memory MCP config string.

    Mirrors the spec's ``lint(config_path) -> LintResult`` shape but takes
    raw text. Use :func:`lint` for filesystem paths.
    """
    if not isinstance(source, str):
        raise TypeError("mcpcheck.lint_source: source must be a str")
    try:
        config = parse_jsonc(source)
    except json.JSONDecodeError as err:
        return LintResult(
            file=file,
            fatal=True,
            issues=[
                Issue(
                    rule_id="invalid-json",
                    severity="error",
                    message=f"Invalid JSON: {err.msg} (line {err.lineno}, col {err.colno}).",
                    json_path="",
                    line=err.lineno or 1,
                )
            ],
        )
    ctx = RuleContext(config=config, source=source, file=file)
    issues: List[Issue] = []
    for rule in ALL_RULES:
        issues.extend(rule(ctx))
    issues.sort(key=lambda i: (i.line, i.json_path, i.rule_id))
    return LintResult(file=file, fatal=False, issues=issues)


def lint(config_path: Union[str, Path]) -> LintResult:
    """Lint an MCP config file at ``config_path``.

    Spec entrypoint: ``lint(config_path) -> LintResult``.
    """
    path = Path(config_path)
    try:
        source = path.read_text(encoding="utf-8")
    except OSError as err:
        return LintResult(
            file=str(path),
            fatal=True,
            issues=[
                Issue(
                    rule_id="unreadable",
                    severity="error",
                    message=f"Could not read file: {err.strerror or err}.",
                    json_path="",
                )
            ],
        )
    return lint_source(source, file=str(path))
