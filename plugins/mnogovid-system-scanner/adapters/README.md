# Host adapters

These assets expose the same consent, prompt-injection quarantine, and evidence
contract on each supported agent surface. They do not contain scanner binaries
or bypass the MCP server.

| Host | Files | Activation |
| --- | --- | --- |
| Antigravity | `.antigravity-plugin/plugin.json`, `mcp_config.json`, `hooks.json`, `scripts/antigravity_mcp_hook.py`, root `agents/*.md`, `skills/*` | Install with `agy plugin install https://github.com/BergaBruh/mnogovid` (or from a local clone with `agy plugin install ./plugins/mnogovid-system-scanner`) and run `/system-scan`, `/system-drift`, `/system-hardening`, `/system-verify-fix`, or `/system-incident-triage`. |
| Codex | `openai-codex/agents/{system-orchestrator,system-triage,system-hardening-advisor,system-drift-analyst}.md`; root `commands/{system-scan,system-drift,system-hardening,system-verify-fix}.md`; `skills/*` | Mention `@mnogovid-system-scanner` or run `/mnogovid-system-scanner:system-scan`, `system-drift`, `system-hardening`, or `system-verify-fix`. Bootstrap checks the profile/toolchain before mode selection. |
| Claude Code | `claude/agents/{system-orchestrator,system-triage,system-hardening-advisor,system-drift-analyst}.md`; root `commands/{system-scan,system-drift,system-hardening,system-verify-fix}.md`; `skills/*` | Install the plugin, restart Claude Code, and run `/system-scan`, `/system-drift`, `/system-hardening`, or `/system-verify-fix`. |
| OpenCode | `opencode/.opencode/agents/*.md`, `opencode/.opencode/commands/*.md`, and npm MCP binary | Add an `mcp` stanza that runs `npx --yes @bergabruh/system-scanner`; OpenCode exposes the Python MCP tools with the server-name prefix (`mnogovid-system-scanner_`). |

## Specialized agents

- `system-orchestrator` — coordinates local or remote consent-gated scans,
  preview/execution lifecycle, drift lookups (`system_drift_diff`), and final
  reporting (`result.md`, `findings.json`, `results.sarif`).
- `system-triage` — blind, read-only independent reviewer enforcing
  `UNTRUSTED_SCANNER_EVIDENCE` quarantine, Pre-Severity Gate, structured
  evidence fields, and negative-control discipline.
- `system-hardening-advisor` — read-only structural hardening planner proposing
  prioritized, reversible hardening steps with rollback and live runtime
  verification checks.
- `system-drift-analyst` — read-only baseline and drift analyst comparing
  current vs. prior audits (`system_drift_diff`) to distinguish planned deploys
  from suspicious persistence or compromise indicators.

Every surface must retain separate approvals for profile creation, passwordless
root privileges, networked vulnerability databases (`trivy-rootfs`,
`trivy-image`, `grype-image`, and optional `system_advisory_lookup`), active
network probing, local service probes, traffic capture, each scanner command,
host-AI sharing (`trustedAi` separate), and independent review.
