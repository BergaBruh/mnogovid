# Mnogovid Marketplace

This repository is the public distribution point for Mnogovid plugins.
It contains a native Antigravity plugin bundle at the repository root,
marketplace catalogs for Codex and Claude Code, and host-specific OpenCode
configuration assets.

The marketplace itself is only a catalog: it does not scan repositories, send
data to an AI model, or install scanner programs. Those actions belong to the
installed plugin and remain consent-gated.

## Catalog

| Plugin | Status | What it provides | Primary users |
| --- | --- | --- | --- |
| `mnogovid-code-scanner` | Available | Workspace SAST, secrets, dependency, SBOM, and IaC assessment. | Antigravity, Codex, Claude Code, and OpenCode users. |
| `mnogovid-system-scanner` | Available | Linux host, container, service, port, firewall, and traffic assessment. | Antigravity, Codex, Claude Code, and OpenCode users. |

The Codex catalog is defined in [`.agents/plugins/marketplace.json`](.agents/plugins/marketplace.json); the Claude Code catalog is in
[`.claude-plugin/marketplace.json`](.claude-plugin/marketplace.json).

## First run and later runs

Both plugins have one unified workflow. In Codex, mention the plugin or run
its command:

```text
@mnogovid-code-scanner
@mnogovid-system-scanner
```

On first use, the workflow checks its profile and installed adapters, then asks
before creating a missing profile. On later use, it validates that profile and
the available toolchain before asking for an analysis mode: adapters only,
adapters plus AI triage, or adapters plus AI triage and independent review.

## What the scanners do

The plugin discovers a workspace, selects relevant allowlisted scanner CLIs,
previews commands, and runs only the scanners the user explicitly approves.
Every completed workflow produces a redacted report bundle (`result.md`,
`findings.json`, and SARIF 2.1.0 `results.sarif`) at:

```text
<project>/.mnogovid/code-scanner/<unixtime>/result.md
```

`mnogovid-system-scanner` is the corresponding host-level plugin. It uses an
explicitly selected, private report directory; previews every fixed argv; and
requires separate approvals for each scanner, active probing of one authorized
IP, and bounded packet-metadata capture. Its report bundle (`result.md`,
`findings.json`, `results.sarif`, and CycloneDX 1.6 `cbom.json`) is written to:

```text
<report-directory>/.mnogovid/system-scanner/<unixtime>/result.md
```

Findings carry deterministic **Fire / Smoke / Ice** urgency tiers (`heat`),
server-side verdict floors (`floorHeld` on prompt-injection, `verdict_claim`, or
hard evidence), per-run `evidenceFenceNonce` quarantine fences, explicit `cuts`
for truncated/withheld output, and deduplicated per-session HMAC
`secretMetadata` without exposing raw secrets. Network-consented advisory
lookups enrich CVEs with CISA KEV, FIRST EPSS, ENISA EUVD, and (for hosts)
distro-scoped backport checks.

| Component | Responsibility | Explicitly does not do |
| --- | --- | --- |
| MCP server | Detects project technology, plans and runs allowlisted scanners, normalizes reports, writes Markdown reports, and prepares redacted AI payloads. | Execute arbitrary shell commands or call an LLM itself. |
| `security-orchestrator` agent | Owns the local-scan boundary: confirmation, preview, execution status, skipped-run reasons, and report storage. | AI triage, web advisory lookups, package installation, or code edits. |
| `security-triage` agent | Independently classifies supplied redacted findings and checks advisory evidence after approval. | Execute scanners or modify a workspace. |
| `security-scan` skill | Defines the evidence-first local scan workflow. | Bypass per-scanner and network approval. |
| `security-triage` skill | Defines redacted AI triage and advisory verification rules. | Treat model output as verified evidence. |

## Safety and consent

The following are independent decisions. A yes to one never implies a yes to
another:

1. Create a missing scanner profile.
2. Permit network-dependent scanners or advisory lookups.
3. Run each scanner process after its exact preview.
4. Share bounded, redacted findings with the host AI.
5. Request an independent agent review.

For the system scanner, passwordless `sudo -n` for root-required adapters, active port scanning, local service probes, image
scanner databases, and traffic capture are additional independent consents. It
never installs a tool, prompts for a sudo password, applies a fix, or writes a packet-capture
file.

Scanner commands use an allowlist and argv execution without a shell, and MCP
tool calls validate arguments recursively against `inputSchema`. Active system
probes block cloud metadata, link-local, raw printer ports, and profile
`excludedTargets` do-not-scan entries. Network permission is a policy gate, not
operating-system egress isolation. Reports redact secret-like fields before they
are written.

## Install

### Antigravity

Install both scanners in one command directly from the Git repository (local
Antigravity App, CLI `agy`, or IDE):

```bash
agy plugin install https://github.com/BergaBruh/mnogovid
```

Or install a single scanner plugin from a local clone:

```bash
git clone https://github.com/BergaBruh/mnogovid.git
agy plugin install ./mnogovid/plugins/mnogovid-code-scanner
# or
agy plugin install ./mnogovid/plugins/mnogovid-system-scanner
```

Then start a new Antigravity session (`agy` or the Antigravity App/IDE) and run
one of the bundled skills (for example `/security-scan`, `/system-scan`,
`/system-drift`, `/system-hardening`, or `/system-verify-fix`) or ask in
natural language. Both scanners run as local stdio MCP servers (not supported
in cloud-only Remote Agents) and require `python3` plus any desired scanner
CLIs installed locally; the plugin never installs system software.

### Codex

```bash
codex plugin marketplace add https://github.com/BergaBruh/mnogovid
```

Then install the scanner plugin you need and start a new Codex task.

### Claude Code

```bash
claude plugin marketplace add https://github.com/BergaBruh/mnogovid
```

### OpenCode

Install directly from a local clone as a native OpenCode v2 plugin by adding the
repository root to `plugins` in `opencode.jsonc` (no `npm install` needed):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    "/path/to/mnogovid"
  ]
}
```

The plugin registers both Python MCP servers via `ctx.mcp.transform`
(`protocol: "legacy"`, `timeout.execution` set to 600s for code-scanner and
1800s for system-scanner), plus all bundled OpenCode subagents, slash commands
(`/security-scan`, `/system-scan`, `/system-drift`, `/system-hardening`,
`/system-verify-fix`), and skills. Existing user overrides in config or
`.opencode/` take precedence. See
[`plugins/mnogovid-opencode-bridge/README.md`](plugins/mnogovid-opencode-bridge/README.md)
for options.

Or, without cloning the repository, register either published package as a
local MCP server; `npx` downloads it and starts the bundled Python bridge
automatically:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "mnogovid-code-scanner": {
      "type": "local",
      "command": ["npx", "--yes", "@bergabruh/code-scanner"]
    },
    "mnogovid-system-scanner": {
      "type": "local",
      "command": ["npx", "--yes", "@bergabruh/system-scanner"]
    }
  }
}
```

The user still needs `python3` and any desired scanner executables installed
locally; the plugin and packages never install system software.

## Repository layout

```text
package.json                            OpenCode v2 root plugin manifest (exports server entry)
.antigravity-plugin/plugin.json         Antigravity root plugin bundle (both scanners)
mcp_config.json                         Antigravity MCP server configuration (code + system)
hooks.json                              Antigravity PreToolUse hook for Mnogovid MCP calls
scripts/antigravity_mcp_hook.py         Antigravity hook helper (lazy call_mcp_tool + eager MCP)
agents/                                 Antigravity subagent definitions
.agents/plugins/marketplace.json        Codex marketplace catalog
.claude-plugin/marketplace.json         Claude Code marketplace catalog
plugins/mnogovid-code-scanner/          Installable plugin (Antigravity, Codex, Claude Code, OpenCode)
plugins/mnogovid-code-scanner/adapters/ Host-specific agent definitions
plugins/mnogovid-opencode-bridge/       OpenCode v2 native plugin (MCP, agents, commands, skills)
plugins/mnogovid-system-scanner/        Installable Linux host-scanning plugin
```

See the plugins’ READMEs for their scanner catalogs and implementation notes:
[code scanner](plugins/mnogovid-code-scanner/README.md) and
[system scanner](plugins/mnogovid-system-scanner/README.md).

## License

Both bundled plugins are licensed under Apache-2.0; see their respective
[`LICENSE`](plugins/mnogovid-code-scanner/LICENSE) files.
