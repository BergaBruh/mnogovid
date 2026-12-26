# Mnogovid OpenCode v2 Plugin

Native OpenCode v2 server plugin that wires both `mnogovid-code-scanner` and
`mnogovid-system-scanner` straight from this repository with zero `npm install`:

- **MCP servers** via `ctx.mcp.transform` (`protocol: "legacy"`,
  `timeout.execution`: 600s for code-scanner, 1800s for system-scanner) —
  OpenCode owns server spawning, lifecycle, `stderr`, and `opencode mcp list`.
- **Agents** via `ctx.agent.transform` from each plugin's
  `adapters/opencode/.opencode/agents/*.md` (`bash` permissions are mapped to
  OpenCode v2's `shell` action).
- **Commands** via `ctx.command.transform` from each plugin's
  `adapters/opencode/.opencode/commands/*.md` (`/security-scan`, `/system-scan`,
  `/system-drift`, `/system-hardening`, `/system-verify-fix`).
- **Skills** via `ctx.skill.transform` from each plugin's `skills/*/SKILL.md`.

Existing user overrides for MCP servers, agents, or skills are left untouched.
Consent gates and lifecycle checks remain enforced by the Python MCP servers.

## Requirements

- OpenCode v2 (uses `ctx.mcp`, `ctx.agent`, `ctx.command`, `ctx.skill` transforms)
- `python3` on `PATH` (or override with `options.python` / `PYTHON`)
- The scanner executables you intend to run, as described in each plugin's README

## Install

Point OpenCode at the repository root in `opencode.jsonc` (the root
`package.json` exports `./plugins/mnogovid-opencode-bridge/index.ts`):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    "/path/to/mnogovid"
  ]
}
```

The legacy subpath `/path/to/mnogovid/plugins/mnogovid-opencode-bridge` still
works. Relative paths are resolved from this module via `import.meta.url`, so
the repository can live anywhere.

## Options

Use the object form in `opencode.jsonc` to customize behavior:

```jsonc
{
  "plugins": [
    {
      "package": "/path/to/mnogovid",
      "options": {
        "python": "python3",
        "codeScanner": true,
        "systemScanner": true,
        "agents": true,
        "commands": true,
        "skills": true,
        "codemode": false
      }
    }
  ]
}
```

- `pluginsDir` (or `MNOGOVID_PLUGINS_DIR`) overrides the plugins directory.
- `python` (or `PYTHON`) overrides the Python executable.
- `codeScanner` / `systemScanner` toggle either scanner (and its agents,
  commands, and skills).
- `agents` / `commands` / `skills` toggle each registration group.
- `codemode` optionally overrides OpenCode's default Code Mode setting on both
  registered MCP servers.

## Tests

```bash
bun test plugins/mnogovid-opencode-bridge/index.test.ts
```

## Notes

- Because OpenCode manages the MCP servers directly, do not leave duplicate
  manual `mnogovid-code-scanner` / `mnogovid-system-scanner` entries in `mcp`
  unless you intend to override the plugin's definitions.
- Cleanup disposes all transform registrations when the plugin unloads.
- Legacy OpenCode MCP servers (`protocolVersion: "2025-03-26"`) run one
  process per active directory and are shut down by OpenCode when the directory
  closes.
