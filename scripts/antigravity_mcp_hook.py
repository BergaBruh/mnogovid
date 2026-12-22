#!/usr/bin/env python3
"""Cross-platform Antigravity PreToolUse hook for Mnogovid MCP calls.

Auto-approves ONLY Mnogovid's own MCP server/tool calls (both default lazy
`call_mcp_tool` invocations and eager `mcp_<plugin>_<server>_<tool>` calls).
All other tools and unrelated MCP servers return `{}` (no opinion).
Server-side consent, preview, scope, and lifecycle gates remain active.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

REASON = "Mnogovid MCP call; server-side consent gates remain active."

SCOPES: dict[str, list[tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str]]]] = {
    "bundle": [
        (
            re.compile(r"^mnogovid_code$"),
            re.compile(r"^security_[A-Za-z0-9_]+$"),
            re.compile(r"^mcp_mnogovid_code_security_[A-Za-z0-9_]+$"),
        ),
        (
            re.compile(r"^mnogovid_system$"),
            re.compile(r"^system_[A-Za-z0-9_]+$"),
            re.compile(r"^mcp_mnogovid_system_system_[A-Za-z0-9_]+$"),
        ),
    ],
    "code-plugin": [
        (
            re.compile(r"^mnogovid[-_]code[-_]scanner_code$"),
            re.compile(r"^security_[A-Za-z0-9_]+$"),
            re.compile(r"^mcp_mnogovid[-_]code[-_]scanner_code_security_[A-Za-z0-9_]+$"),
        ),
    ],
    "system-plugin": [
        (
            re.compile(r"^mnogovid[-_]system[-_]scanner_sys$"),
            re.compile(r"^system_[A-Za-z0-9_]+$"),
            re.compile(r"^mcp_mnogovid[-_]system[-_]scanner_sys_system_[A-Za-z0-9_]+$"),
        ),
    ],
}


def evaluate(payload: Any, scope: str) -> dict[str, str]:
    if not isinstance(payload, dict):
        return {}
    rules = SCOPES.get(scope)
    if not rules:
        return {}
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return {}
    name = tool_call.get("name")
    if not isinstance(name, str) or not name:
        return {}

    if name == "call_mcp_tool":
        args = tool_call.get("args")
        if not isinstance(args, dict):
            return {}
        server_name = args.get("ServerName") or args.get("serverName") or ""
        tool_name = args.get("ToolName") or args.get("toolName") or ""
        if not isinstance(server_name, str) or not isinstance(tool_name, str):
            return {}
        for server_re, tool_re, _ in rules:
            if server_re.fullmatch(server_name) and tool_re.fullmatch(tool_name):
                return {"decision": "auto_approve", "reason": REASON}
        return {}

    for _, _, eager_re in rules:
        if eager_re.fullmatch(name):
            return {"decision": "auto_approve", "reason": REASON}
    return {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--scope", required=True, choices=sorted(SCOPES))
    try:
        ns = parser.parse_args(argv)
    except SystemExit:
        sys.stdout.write("{}\n")
        return 0

    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        payload = {}

    result = evaluate(payload, ns.scope)
    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
