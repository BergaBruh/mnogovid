# Mnogovid System Scanner

Scanner evidence is saved server-side. Synchronous `system_run` results are
recorded automatically; `system_record_job` records completed background jobs.
Before triage/finalization the server collects pending results and refuses to
continue while jobs are running. Use `system_read_run` to inspect saved results.
Return `findingId` unchanged in every AI/reviewer note; numeric indexes alone
are insufficient for new evidence. Never synthesize scanner entries or Python
generators. Reports retain the full document up to 16 MiB; over-limit reports
fail explicitly while retaining state. Finalized state stays readable and
repeat finalization returns the same report.

Mnogovid System Scanner is a consent-gated Linux host assessment plugin. It
orchestrates installed local tools and records redacted evidence; it never
installs software, applies a fix, deletes/quarantines a file, saves PCAPs, or
runs shell text.

It is intentionally layered. No tool can prove a Linux host is clean: a
rootkit can hide from user-space checks, package CVE state can differ because
of distribution backports, and encrypted or unobserved traffic cannot be fully
inspected.

## Coverage

| Scan group | Area | Allowlisted adapters |
| --- | --- | --- |
| `host` | Host baseline, hardening, MAC, sysctls, and capabilities | `lynis` (root, bg), `sshd-config` (`sshd -T`, root), `sysctl-security` (curated `sysctl` keys), `systemd-security` (`systemd-analyze security`), `apparmor-status` (`aa-status --json`, root), `selinux-status` (`sestatus`), `file-capabilities` (`getcap -r /usr/bin /usr/sbin /bin /sbin`) |
| `host` | Runtime inventory, packages, persistence, audit, kernel, and logs | `osquery` (deleted-on-disk processes, root, bg), `host-packages-dpkg` (`dpkg-query` PURL + source packages + held packages), `host-packages-rpm` (`rpm -qa` PURL + source RPMs), `systemd-enabled`, `systemd-timers`, `audit-rules` (root), `kernel-modules`, `journal-warnings` |
| `malware` | Malware and rootkits | `clamav` (root, bg), `rkhunter` (root, bg), `chkrootkit` (root, bg) |
| `integrity` | File/package integrity and host CVEs | `aide` (root, bg), `debsums` (root, bg), `rpm-verify` (`rpm -Va`, root, bg), `debsecan`, `needrestart` (`needrestart -b -r l`, root — outdated kernel / un-reloaded libraries), `trivy-rootfs` (`trivy rootfs`, network + root + bg — distro-agnostic host CVEs) |
| `containers` | Containers, image CVEs, and Kubernetes CIS posture | `docker-containers`, `docker-security-options`, `docker-inspect`, `podman-containers`, `trivy-image` (network), `grype-image` (network), `dockle-image`, `kube-bench` (`kube-bench --json`, root, bg — when `kubelet`/`kubectl` present) |
| `services` | Web, database, and local AI/agent service posture | `nginx-config` (root), `apache-config` (`apache2ctl -t`, root); bounded local `mysql-status`, `postgres-status`, `redis-info`, `mongodb-status`, `clickhouse-version`, and localhost read-only `ai-endpoint-probe` (`serviceProbe`, checking Ollama/vLLM/LiteLLM/Open WebUI/ComfyUI/Ray/Dify/n8n/Hermes metadata GET endpoints) |
| `network` | Listeners, firewall, brute-force defense, TLS/SSH crypto, and active ports | `listeners` (`ss`, root — also flags non-loopback AI/agent servers, cleartext Telnet/FTP/r-services, and exposed DB ports), `nftables` (root), `iptables` (root), `ufw` (root), `fail2ban-status` (`fail2ban-client status`, root), `nmap-local` (explicitly authorized literal IP, top 100 ports, printer-safe `--exclude-ports 515,9100-9107`, blocks cloud metadata/link-local/profile `excludedTargets`), `testssl-local` (authorized TLS audit), `sshamble-local` (authorized SSH pre-auth & badkeys audit), `openssl-pqc-probe` (authorized browser-order `X25519MLKEM768` handshake check) |
| `traffic` | Live traffic metadata (bounded) | `tshark-summary` (root, bg, 5–300 seconds, metadata only — no PCAP) |

Missing executables are recorded as coverage gaps. The plugin does not attempt
to install them. Root-required adapters (including full-filesystem ClamAV,
Lynis, `sshd-config`, `apparmor-status`, `needrestart`, `trivy-rootfs`,
`kube-bench`, `apache-config`, `fail2ban-status`, AIDE, firewall/audit
inspection, listener ownership, rootkit checks, and TShark) use non-interactive
`sudo -n` only after separate consent; if passwordless sudo is unavailable, the
result is a coverage gap.

Claude Code and Antigravity integrations include a `PreToolUse` hook that
auto-allows only this plugin's MCP tool names. It does not allow Bash, native
file reads, or other MCP servers; server-side lifecycle, consent, preview,
scope, and target checks remain mandatory. Reload plugins or restart your host
client after installing an update.

## Agents, skills, and commands

### Specialized agents

- **`system-orchestrator`** — coordinates consent-gated local or remote scans,
  preview/execution lifecycle, baseline drift queries (`system_drift_diff`),
  and final reporting (`result.md`, `findings.json`, `results.sarif`).
- **`system-triage`** — blind, read-only independent reviewer validating
  redacted evidence without host-AI verdicts, enforcing prompt-injection
  quarantine, Pre-Severity Gate, structured evidence tuples, and
  negative-control discipline.
- **`system-hardening-advisor`** — read-only structural hardening planner
  (`system_read_run`, `system_prior_runs`, `system_drift_diff`,
  `system_advisory_lookup`) proposing grouped, reversible hardening changes
  with rollback plans, blast-radius notes, and live runtime verification steps.
- **`system-drift-analyst`** — read-only baseline and drift analyst
  (`system_drift_diff`, `system_prior_runs`, `system_read_run`,
  `system_remote_call`) comparing current vs. prior audits to separate planned
  deploys from suspicious persistence or compromise indicators.

### Skills

- `system-setup` — optional OS-aware missing-tool installation and
  configuration between `system_bootstrap` and scan-group selection (outside
  the read-only MCP server, per-command shell/SSH consent, Debian/Ubuntu,
  Fedora/RHEL/Alma/Rocky, and Arch/Manjaro/EndeavourOS references; no
  `sudoers.d` edits).
- `system-scan` — adapters-only consent-gated Linux host scan.
- `system-scan-ai` — scan plus bounded host-AI triage (`strict-redacted` or
  separately consented `trustedAi`).
- `system-scan-agent` — scan plus host-AI triage and blind independent
  `system-triage` review.
- `system-triage` — independent read-only review contract and verdict rules.
- `system-hardening` — read-only structural hardening proposal workflow via
  `system-hardening-advisor`.
- `system-drift` — repeat-audit host drift and regression analysis via
  `system-drift-analyst` and `system_drift_diff`.
- `system-verify-fix` — read-only runtime remediation verification returning
  `fixed`, `still_vulnerable`, or `inconclusive` (verifies live runtime state
  such as `sshd -T`, `sysctl`, active firewall rules, and `needrestart`
  reloaded libraries — never treats an on-disk config edit alone as proof).
- `system-incident-triage` — non-destructive read-only suspicious-host triage
  correlating `osquery`, `listeners`, `systemd-enabled`, `systemd-timers`,
  `kernel-modules`, `journal-warnings`, `file-capabilities`,
  `rkhunter`/`chkrootkit`/`clamav`, and optional `tshark-summary` (never
  initializes an AIDE baseline or modifies a suspected compromised host).

### Slash commands

| Command (Claude Code / OpenCode) | Codex equivalent | Purpose |
| --- | --- | --- |
| `/system-scan [--flag=demo]` | `/mnogovid-system-scanner:system-scan [--flag=demo]` | Unified local/remote consent-gated host scan |
| `/system-drift [runId] [baselineReportId]` | `/mnogovid-system-scanner:system-drift` | Read-only posture drift and regression analysis |
| `/system-hardening [runId]` | `/mnogovid-system-scanner:system-hardening` | Read-only structural hardening planner |
| `/system-verify-fix [baselineReportId]` | `/mnogovid-system-scanner:system-verify-fix` | Live runtime remediation verification |

## Run

Before ClamAV, select the total runtime budget (1–60 minutes, default 60).
Use the same `timeoutSeconds` in preview and execution. The approved command
runs trusted GNU `timeout` under `sudo`: TERM at the deadline, KILL after 5
seconds. Sudo policy must permit that wrapper. Record timeout results as
incomplete; partial findings are retained. Silence with `--infected
--no-summary` is normal, and an AI stream interruption does not mean the
scanner must be killed.

Install it from the Mnogovid marketplace, then use one of the native Codex
commands:

```text
@mnogovid-system-scanner
/mnogovid-system-scanner:system-scan
/mnogovid-system-scanner:system-drift
/mnogovid-system-scanner:system-hardening
/mnogovid-system-scanner:system-verify-fix
```

The `@` mention invokes the plugin onboarding prompt. The unified command first
asks whether to assess the local host or a remote SSH alias, checks
the profile and toolchain, and creates a missing profile only after consent.
On later runs it validates the existing profile and available adapters before
asking which mode to use: adapters only, adapters plus AI triage, or adapters
plus AI triage and independent review. It collects all scanner permissions
separately.

### Provide scan parameters in the prompt

You can supply choices and explicit approvals in your initial prompt, for
example:

```text
Scan the remote server audit@example.com using Mnogovid System Scanner.
I approve connecting to this target and checking runner readiness. Do not
deploy or update the runner, or create a missing profile.
Select Host baseline and Network exposure, using adapters-only mode.
Do not use sudo, active Nmap probes, traffic capture, service probes, or
networked vulnerability databases. Skip unavailable checks and report gaps.
```

Replace the example target with one you are authorized to assess. The workflow
still requires individual approval after each exact command preview; supplying
parameters in advance does not guarantee an unattended scan. OpenCode or the
host client may also require separate tool permissions.

### Remote server over SSH-stdio MCP

For the usual setup, define an exact `Host` alias directly in `~/.ssh/config`
for a dedicated audit account, then use the same unified command and choose
the remote option. You may instead enter a complete `user@host` or
`user@host:port` target; that form does not read `~/.ssh/config`. For a
config-free target, an optional local `identityFile` path is passed to SSH as
`-i` after connection consent; the key contents are never read or sent to a
model. Raw hostnames, wildcard aliases, and ambiguous/non-canonical SSH targets
are rejected:

```text
/mnogovid-system-scanner:system-scan
```

The command asks the user to provide the alias/target; it never enumerates
aliases by reading `~/.ssh/config`. It asks for explicit connection approval
before validating an alias, reading `~/.ssh/config`, or connecting. It then
connects over SSH stdio with agent and forwarding disabled, validates the host
key, finds a Python 3 executable (`python3`, `python`, or a common absolute
path). The non-interactive probe adds `$HOME/.local/bin`, `/usr/local/bin`,
`/usr/bin`, and `/bin` to the remote PATH before checking names, then checks
the fixed runner path under `~/.local/share/mnogovid-system-scanner` (expected
remote runner release: `2.7.0`). If the runner is absent or outdated, it
separately asks before deploying or updating it.
There is no remote MCP port, remote path, Python path, or local TOML to manage.
The workflow passes the current local report directory to the bridge. Scanner
state is kept privately on the remote host while the finalized redacted
`result.md`, `findings.json`, and SARIF 2.1.0 `results.sarif` are mirrored into
the local `.mnogovid/system-scanner/<timestamp>/` directory and returned with
`storedLocally: true`. `system_drift_diff`, `system_prior_runs`, and
`system_read_run` are also allowlisted inside `system_remote_call`.

### Demo initialization

For a restricted demonstration workflow, invoke the unified command with the
single optional flag:

```text
/mnogovid-system-scanner:system-scan --flag=demo
```

The flag is accepted only during first profile creation and is persisted in
`.mnogovid-system-scanner.json`. Demo mode retains local and remote scans,
normal system/network scanner tool calls, all analysis modes, report ingestion,
OSV advisory lookups, drift diffing, and independent review. Remote runner
preparation/deployment remains available because it is part of a remote scan.
An existing standard profile is not silently converted to demo mode.

### Antigravity

Install the full Mnogovid bundle (both code and system scanners) directly from
the Git repository (local Antigravity App, CLI `agy`, or IDE):

```bash
agy plugin install https://github.com/BergaBruh/mnogovid
```

Or install only `mnogovid-system-scanner` from a local clone:

```bash
git clone https://github.com/BergaBruh/mnogovid.git
agy plugin install ./mnogovid/plugins/mnogovid-system-scanner
```

Start a new Antigravity session in the selected report directory and invoke
`/system-scan`, `/system-drift`, `/system-hardening`, `/system-verify-fix`, or
`/system-incident-triage`. Local stdio MCP plugins are supported in local
Antigravity surfaces (not cloud-only Remote Agents).

### Claude Code

Install the plugin from the configured marketplace, start Claude in the
selected report directory, then invoke:

```text
/system-scan
/system-drift
/system-hardening
/system-verify-fix
```

### OpenCode

Add the MCP server to the project or global `opencode.json` and restart
OpenCode:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "mnogovid-system-scanner": {
      "type": "local",
      "command": ["npx", "--yes", "@bergabruh/system-scanner"],
      "enabled": true
    }
  }
}
```

`npx` installs and starts the bundled Python MCP server; no absolute path or
copied `.opencode` assets are needed. OpenCode exposes its tools with the
`mnogovid-system-scanner_` prefix and still requests every recorded consent.
`python3` and individual scanner executables remain system prerequisites and
are never installed by the package.

First inspect the host/tool availability without starting a scanner:

```bash
python3 /path/to/mnogovid-system-scanner/scripts/init.py /safe/report-directory --json
```

This manual initializer is optional; the unified workflow uses `system_bootstrap`
first. A profile records discovery only and never grants scanner permission:

```bash
python3 /path/to/mnogovid-system-scanner/scripts/init.py /safe/report-directory --json --write
```

The equivalent manual demo initialization is:

```bash
python3 /path/to/mnogovid-system-scanner/scripts/init.py /safe/report-directory --json --write --flag=demo
```

For every adapter the agent previews its exact argv and asks for approval.
Additional controls are deliberately separate:

- Host and image vulnerability scanners with external vulnerability databases
  (`trivy-rootfs`, `trivy-image`, `grype-image`) require `network` consent and
  per-scanner approval (`trivy-image` and `grype-image` also require an image
  reference; `trivy-rootfs` also requires `rootPrivileges`).
- `nmap-local` needs recorded lifecycle active-network consent,
  `authorizedTarget=true`, and one explicitly authorized canonical literal IP.
- Database clients require `serviceProbe` consent and use only fixed local,
  read-only status commands. Their raw output is withheld after normalization.
- `tshark-summary` needs recorded lifecycle traffic-capture consent, a named
  interface, and a 5–300 second capture interval. It emits metadata to the
  scanner result only, not a PCAP file; packet metadata can still be sensitive.

The database adapters use fixed local read-only status/version commands. They
can be unavailable when a service is not local, its socket is inaccessible, or
it requires credentials; such a result is a coverage gap, not a clean bill of
health.

Before choosing scan groups or an analysis mode, bootstrap returns
`osFamily`, `distroId`, `distroVersion`, `preferredPackageManager`, available
and missing adapters (annotated with `sourceTier`, `skipReason`, `installable`,
and per-tool `setup` hints), and `configAttentionAdapters` for already
installed tools that still need configuration or baseline checks (`clamav`,
`aide`, `rkhunter`, `audit-rules`, `fail2ban-status`). The same readiness payload
is collected from a remote host through the SSH runner. The MCP server itself
never installs or configures utilities; in the main agent session, the optional
`system-setup` skill sits between bootstrap discovery and scope selection and
offers consent-gated per-command setup via shell or SSH (without `sudoers.d`
changes).

The workflow then asks which scan groups to enable (`host`, `malware`,
`integrity`, `containers`, `services`, `network`, and `traffic`). `system_plan`
marks groups with detected runtimes or service hints; unselected groups are
enforced in the lifecycle and their adapters cannot execute. This prevents
probing an absent database or starting traffic capture when it was not
requested.

Long-running jobs expose `system_record_job`, which polls and records the
normalized result server-side. The agent must not run raw SSH/Bash checks,
transcribe scanner JSON, or invent recorder names such as `registry_record`.

`system_poll_job` and `system_record_job` accept `waitSeconds` (default 5,
range 0–10). They return early on completion, or return running after the wait
so the chat can show progress. This works through `system_remote_call` too;
put `waitSeconds` inside `arguments`. It reduces rapid polling but cannot
prevent an AI-provider stream failure. Preserve `runId`/`jobId` and check the
same job after reconnecting, without restarting the scan.

## Reports, SARIF 2.1.0, CycloneDX 1.6 CBOM, and host drift diff

Reports are written only after `system_finalize_run`:

```text
<report-directory>/.mnogovid/system-scanner/<timestamp>/result.md
<report-directory>/.mnogovid/system-scanner/<timestamp>/findings.json
<report-directory>/.mnogovid/system-scanner/<timestamp>/results.sarif
<report-directory>/.mnogovid/system-scanner/<timestamp>/cbom.json
```

`system_finalize_run` returns `sarifPath` and `cbomPath` alongside `path`
(`result.md`) and `findingsPath` (`findings.json`) and mirrors all four locally
for remote SSH runs. `results.sarif` conforms to SARIF 2.1.0 with
`partialFingerprints`, CWE/STRIDE tags, Fire/Smoke/Ice `heat` metadata, and
non-failing coverage-by-group entries. `cbom.json` conforms to **CycloneDX 1.6**
(Cryptographic Bill of Materials) recording observed TLS/SSH algorithms,
`nistQuantumSecurityLevel`, and post-quantum readiness (`broken` / `classical` /
`supported` / `ready` / `not_measured`). Classical-only PQC findings stay in a
non-urgent planning tier so they never drown immediate operational risks.

The Markdown report is reader-first: verdict, executive summary, actionable
findings, severity/status tables, text bar charts with Mermaid chart
equivalents, coverage-by-group, a bounded group-to-adapter-to-evidence
relationship graph, coverage gaps with recovery guidance, scanner coverage,
security-relevant observations, recorded consent, distinct AI/independent-review
tables, **"Changes since previous run"** (findings delta + host posture drift),
and **"Disagreements and retracted host-AI claims"** whenever host-AI triage
and independent `agentReview` disagree. Transport JSON is kept out of
`result.md`; structured lifecycle state remains in the private `run-state.json`.
Priority findings get a bug-report-style detail block: summary, evidence
reference, verification step, impact boundary, and conditional mitigation
guidance; lower-priority findings remain in the overview table. AI/reviewer
comments are shown next to priority findings, while the report keeps only
aggregate classification counts for the rest. The final
`Sources and manual verification` section maps lifecycle, scanner-result, and
finding IDs back to `system_read_run` and explains what can be checked in an
external advisory database. A failed, missing, or declined adapter is a
coverage gap—not a clean result.

### Host posture drift (`system_drift_diff`)

Each finalized `findings.json` stores a compact redacted `hostPostureSnapshot`
(listeners, enabled systemd units, systemd timers, kernel modules, containers,
and SSH/MAC posture indicators) and a `regressionDiff` comparing against the
latest prior baseline. Use the read-only `system_drift_diff` tool (inputs:
`reportDirectory`, optional `runId`, optional `baselineReportId`) — or
`/system-drift` — to inspect `findingsDelta` (`newFindings`, `resolvedFindings`,
`persistingFindings`, counts) and `postureDrift` (added/removed listeners,
units, timers, kernel modules, containers) locally or over `system_remote_call`.

## AI, prompt-injection quarantine, and independent review

Finalization writes `findings.json` beside `result.md` and `results.sarif`;
JSON verdicts are authoritative, not report prose. New reviews use `confirmed`
with `evidenceQuote` and optional severity, `needs_validation` with `blocker`
and safe read-only `validationPlan`, or `rejected` with `reason`. Severity is
allowed only for confirmed findings. Optional structured `verdict_fields`
(`source`, `control`, `sink`, `boundary`, `counterevidence`, `proofGaps`,
`negativeControl`) are preserved cleanly alongside canonical verdicts. Legacy
`true_positive`/`needs_review`/`false_positive` remain accepted aliases.
Preserve `findingId` in notes and process every triage page.

**Indirect prompt-injection quarantine & server-side verdict floors:**
`system_ai_triage_payload`, `system_read_run`, `system_drift_diff`, and
`system_ingest` defang hostile Unicode tag smuggling, bidi overrides, zero-width
clusters, chat-template special tokens, and forged envelope markers, and return
`untrustedEvidenceEnvelope: "UNTRUSTED_SCANNER_EVIDENCE"`, a per-run random
`evidenceFenceNonce`, `injectionRisk` (`low` | `medium` | `high`), and
`injectionSignals[]` (including SpikeStrip workflow/canary/false-lead/impossible-task
families and host `verdict_claim` patterns). Server-side verdict floors hold AI
`rejected` attempts (`floorHeld: true`, `disputed: true`, effective verdict
`needs_validation`) whenever injection signals or direct hard evidence apply,
and reject notes that echo planted hex canary markers. Truncated output is
disclosed explicitly via `cuts` ("unknown, NOT absent"), and scrubbed secrets
carry deduplicated per-session HMAC `secretMetadata` without leaking values.

`system_prior_runs` reads history by stable fingerprint. Only unchanged,
unassessed evidence matching a prior `rejected` verdict without injection or
floor holds is marked `suppressedByPrior`; findings remain visible. Independent
reviewers (`system-triage`) receive no host-AI verdicts, confidence, or
rationale, enforce the Pre-Severity Gate for `critical`/`high`, apply
negative-control discipline (distro backports, localhost-only listeners behind
active firewalls, out-of-model vs. false positive), and surface disagreements in
`"Disagreements and retracted host-AI claims"`. Secret-bearing paths, JWTs, URL
passwords, Stripe/Anthropic/SendGrid/npm/PyPI/Azure/Slack/Discord/Google/AWS/GitHub/GitLab
tokens, Bearer/Cookie/Set-Cookie headers remain scrubbed. Coverage is reported
per scan group; partial passes never prove a clean host.

The AI and independent-review modes create bounded payloads only after their
own separate approvals. Strict-redacted mode is the default; `trustedAi` can
expand non-secret diagnostics for the selected AI. Both assessments are
advisory and remain distinct from the scanner evidence. Even when `trustedAi`
is enabled, credentials, tokens, private keys, and authentication headers
remain scrubbed.

Read saved results with `system_read_run(reportDirectory, runId, scannerOffset)`.
It returns one scanner per page, including exit code, retained diagnostics, and
prompt-injection quarantine metadata. AI triage payloads are capped at 40
findings per call. Pass `reportDirectory`, `runId` and `findingOffset`, without
`findings`, to read stored evidence directly; the server merges recorded AI
batches, ignores duplicate records, and requires complete index coverage before
finalization.

Use `system_ingest` to normalize a pre-existing private local JSON or SARIF
report inside the selected report directory without starting a process.
`system_advisory_lookup` queries distro-scoped OSV (e.g. `Debian:12`,
`Ubuntu:22.04`, `Alpine:v3.19`) plus optional Red Hat Security Data API for
backport status (`patched` | `vulnerable` | `backport` | `unknown`, flagging
third-party PPA/backports builds) and enriches CVEs with CISA KEV, FIRST EPSS,
and ENISA EUVD exploitation intelligence (gracefully recording HTTP 403/429 or
transient errors per lookup) only after explicit `allowNetwork=true` approval.
Passing `reportDirectory` and `runId` persists `exploitIntel` on the run so
Fire/Smoke/Ice `heat` scoring in `result.md` and `findings.json` reflects
real-world exploitation. MCP tool calls also enforce strict recursive runtime
argument validation against each tool's `inputSchema`.

## Attribution

Triage stance, severity gates, structural hardening, fix verification,
prompt-injection defense, exploitation prioritization, crypto readiness / CBOM,
and regression/drift methodology draw on concepts from:
- Cloudflare `security-audit-skill` (MIT, https://github.com/cloudflare/security-audit-skill)
- Alibaba `open-code-review` (Apache-2.0, https://github.com/alibaba/open-code-review)
- OpenAI `codex-security` (`propose-security-hardening`, `verify-fix`, Apache-2.0)
- BitterSecurity `Decepticon` (Apache-2.0)
- Sachin Sharma / `Claude-BugHunter` (CC BY 4.0)
- Clean-room architectural ideas inspired by `CVEngine` (Fire/Smoke/Ice heat, server-side verdict floors, SpikeStrip/canary defense, distro backport classification, TLS/SSH PQC readiness & CycloneDX CBOM, AI-server exposure posture; no GPL code copied)

## Development

Validate the manifest and exercise the JSON-RPC server without starting a
scanner:

```bash
python3 /path/to/plugin-creator/scripts/validate_plugin.py /path/to/mnogovid-system-scanner
python3 -m unittest discover -s /path/to/mnogovid-system-scanner/tests -v
```

Licensed under the Apache License 2.0.

## Troubleshooting

- **Profile missing:** rerun the unified workflow and approve profile creation.
- **Profile invalid:** stop and repair it explicitly; the workflow will not
  scan through an invalid profile.
- **Adapter missing or permission denied:** install or grant the required
  read-only access through normal system administration, then rerun bootstrap.
- **Remote runner unavailable or outdated:** verify only the SSH alias and
  known host key, then rerun the remote bootstrap. It finds Python automatically
  and asks before deploying or updating the fixed runner (`2.7.0`).
- **No findings:** a completed set of checks cannot prove the absence of
  compromise, unseen traffic, or kernel-level stealth. Review coverage gaps.
