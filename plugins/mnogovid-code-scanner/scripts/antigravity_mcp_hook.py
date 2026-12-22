#!/usr/bin/env python3
"""Cross-platform Antigravity PreToolUse hook for Mnogovid Code Scanner MCP calls.

Auto-approves ONLY this plugin's MCP server/tool calls (both default lazy
`call_mcp_tool` invocations and eager `mcp_<plugin>_<server>_<tool>` calls).
All other tools and unrelated MCP servers return `{}` (no opinion).
Server-side consent, preview, scope, and lifecycle gates remain active.
"""
from __future__ import annotations

import json
import re
import sys
from typing import Any

REASON = "Mnogovid MCP call; server-side consent gates remain active."
SERVER_RE = re.compile(r"^mnogovid[-_]code[-_]scanner_code$")
TOOL_RE = re.compile(r"^security_[A-Za-z0-9_]+$")
EAGER_RE = re.compile(r"^mcp_mnogovid[-_]code[-_]scanner_code_security_[A-Za-z0-9_]+$")


def evaluate(payload: Any) -> dict[str, str]:
    if not isinstance(payload, dict):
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
        if (
            isinstance(server_name, str)
            and isinstance(tool_name, str)
            and SERVER_RE.fullmatch(server_name)
            and TOOL_RE.fullmatch(tool_name)
        ):
            return {"decision": "auto_approve", "reason": REASON}
        return {}

    if EAGER_RE.fullmatch(name):
        return {"decision": "auto_approve", "reason": REASON}
    return {}


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        payload = {}
    sys.stdout.write(json.dumps(evaluate(payload)) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
