# Mnogovid Code Scanner

Mnogovid Code Scanner runs approved local security tools, turns their output
into a readable Markdown report, and can add an evidence-bound AI explanation
or an independent agent review. It does not install scanners, change project
files, or apply fixes.

Claude Code and Antigravity integrations include a `PreToolUse` hook that
auto-allows only this plugin's MCP tool names. It does not allow Bash, file
edits, or other MCP servers; scanner lifecycle and network-consent checks remain
mandatory.

## Install and run

All hosts need Python 3 and the scanner executables they intend to run on
`PATH`. The normal entrypoint bootstraps the profile and toolchain itself; the
manual initializer below is only for inspection outside an agent session.

Choose the section for your agent host. The scan modes and consent policy are
the same everywhere; only installation and invocation differ.

### Antigravity

Install the full Mnogovid bundle (both code and system scanners) directly from
the Git repository (local Antigravity App, CLI `agy`, or IDE):

```bash
agy plugin install https://github.com/BergaBruh/mnogovid
```

Or install only `mnogovid-code-scanner` from a local clone:

```bash
git clone https://github.com/BergaBruh/mnogovid.git
agy plugin install ./mnogovid/plugins/mnogovid-code-scanner
```

Start a new Antigravity session in the target project and invoke `/security-scan`
(or `/security-scan-ai` / `/security-scan-agent`). Local stdio MCP plugins are
supported in local Antigravity surfaces (not cloud-only Remote Agents).

### Codex

Install from the marketplace that contains the plugin:

```bash
codex plugin add mnogovid-code-scanner@<marketplace-name>
```

Open a new Codex task after installation, then invoke the plugin or its one
unified command:

```text
@mnogovid-code-scanner
/mnogovid-code-scanner:security-scan
```

The onboarding workflow checks the profile and scanner toolchain first. On the
first run it asks before creating `.mnogovid-code-scanner.json`; later runs
validate that profile and show missing adapters before asking how to analyze the
evidence: adapters only, adapters plus AI triage, or adapters plus AI triage
and independent review. Each scanner still needs a preview and approval.

### Claude Code

Install the plugin from your configured Claude Code marketplace. Its
`.claude-plugin/plugin.json` and bundled MCP configuration provide the plugin
entry point. Start Claude in the target project:

```bash
cd /path/to/project
claude
```

Then invoke one of the plugin's slash commands:

```text
/security-scan
```

### OpenCode

Add the MCP server to the project or global `opencode.json` and restart
OpenCode:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "mnogovid-code-scanner": {
      "type": "local",
      "command": ["npx", "--yes", "@bergabruh/code-scanner"],
      "enabled": true
    }
  }
}
```

`npx` installs and starts the bundled Python MCP server; no absolute path or
copied `.opencode` assets are needed. OpenCode exposes its tools with the
`mnogovid-code-scanner_` prefix and still requests every recorded consent.
`python3` and individual scanner executables remain system prerequisites and
are never installed by the package.

## Choose a mode

| Mode | Use it when | Result |
| --- | --- | --- |
| Adapters only | You need reproducible scanner evidence. | Findings and coverage report. |
| Adapters + AI triage | You want bounded, redacted AI classification. | Scanner evidence plus AI notes. |
| Adapters + AI triage + independent review | You need a second assessment. | Scanner evidence, AI notes, and review. |

The AI and agent are reviewers, not vulnerability scanners. Scanner evidence
remains the source of record.

## Scope and consent

Say “scan the whole workspace” to authorize discovery and planning across the
entire current project. The normal scanner exclusions still apply: `.git`,
dependency/vendor directories, virtual environments, caches, build artifacts,
and previous `.mnogovid` reports.

Each permission is independent:

| Permission | What it allows |
| --- | --- |
| Profile creation | Create a missing `.mnogovid-code-scanner.json`; an invalid profile stops the workflow. |
| Network consent | Run a network-dependent scanner after it is separately approved. It is a policy gate, not network isolation. |
| Per-scanner approval | Start one specific scanner process after its command preview and recorded lifecycle `runId`. |
| AI sharing | Send a bounded payload to the host AI; `trustedAi` may expand non-secret diagnostics after separate consent, while secrets remain scrubbed. |
| Agent review | Give the same bounded evidence (without host-AI verdicts) to `security-triage`. |

No permission implies another. A whole-workspace authorization does not permit
network access, profile writing, or scanner execution by itself. Read-only
`security_resolve_policy` resolves hierarchical `SECURITY.md` files (`untrustedPolicyData: true`)
for triage context only and never waives consent.

## Report

Finalization (`security_finalize_run`) writes `findings.json` and `results.sarif`
(returned as `sarifPath`) beside `result.md`. `results.sarif` is SARIF 2.1.0 with
git provenance (`versionControlProvenance` from `sourceRef`),
`partialFingerprints`, CWE/STRIDE rule tags, urgency heat metadata, and
non-failing coverage entries (`pass` / `open` / `notApplicable`) for planned
adapters.

Findings carry a deterministic **Fire / Smoke / Ice** urgency tier (`heat` and
`heatReason`) alongside scanner severity so proof and known exploitation rank
above raw CVSS. `security_advisory_lookup` (gated by `allowNetwork=true`)
queries OSV and enriches CVE IDs with CISA KEV, FIRST EPSS, and ENISA EUVD
exploitation intelligence (plus ransomware campaign flags, gracefully recording
HTTP 403/429 or per-CVE errors without failing the lookup). Passing `workspace`
and `runId` persists `exploitIntel` on the active run so finalize uses live
exploitation intel in Fire/Smoke/Ice `heat` scoring.

Machine-readable verdicts in `findings.json` are authoritative; report prose
does not change them. New reviews use `confirmed` (requires `evidenceQuote`,
optional severity), `needs_validation` (requires `blocker` and safe
`validationPlan`), or `rejected` (requires `reason`). Severity is forbidden for
non-confirmed verdicts. Legacy `true_positive`, `needs_review`, and
`false_positive` remain accepted aliases. Triage notes also accept optional
structured evidence fields (`source`, `control`, `sink`, `boundary`,
`counterevidence`, `proofGaps`, `policyBasis`). Server-side verdict floors hold
AI `rejected` attempts (`floorHeld: true`, `disputed: true`, effective verdict
`needs_validation`) whenever a finding carries prompt-injection/`verdict_claim`
signals or hard scanner evidence (such as a provider-verified active secret),
and reject triage notes that echo planted hex canary markers.

`security_plan` discovers workspace `SECURITY.md` paths in `policyFiles`, and
`security_resolve_policy` resolves root-to-leaf policies for a given `scopePath`
(closest scoped policy wins; missing policy neither confirms nor rejects).
`security_prior_runs` reads prior verdicts by stable fingerprint. Only unchanged
unassessed evidence matching a prior `rejected` verdict without injection or
floor holds receives `suppressedByPrior`; findings remain visible. Comparing
against the latest prior `findings.json` produces `regressionDiff` (`newFindings`,
`resolvedFindings`, `persistingFindings`, `baselineReportId`) in `findings.json`
and a **Changes since previous run** section in `result.md`.

Preserve `findingId` in review notes and follow `nextOffset` through all triage
pages. Independent reviewers receive no host-AI verdicts, confidence, or
rationale. When host-AI triage and independent `agentReview` disagree,
overturned host-AI claims are retained explicitly in **Disagreements and
retracted host-AI claims** (`result.md`) and `disagreement` (`findings.json`)
rather than silently dropped. Secret-bearing paths remain withheld even with
`trustedAi`. Source positions that cannot be verified are marked
`location_unverified`, not newly confirmed.

Scanner execution and `security_ingest` normalize all allowlisted code-scanner
adapters (`semgrep`, `gosec`, `bandit`, `brakeman`, `gitleaks`, `kingfisher`
offline scan recommended alongside `gitleaks`, `kingfisher-validate` opt-in
network-consented live validator,
`trufflehog`, `detect-secrets`, `trivy-fs`, `osv-scanner`, `grype`, `syft` SBOM
inventory without false vulnerabilities, `cargo-audit`, `cargo-deny`, `pip-audit`,
`npm-audit`, `pnpm-audit`, `yarn-audit`, `govulncheck`, `bundler-audit`,
`composer-audit`, `checkov`, `kics`) plus SARIF, GitHub Dependabot JSON, and
GitHub Code Scanning JSON alerts. Output truncation is disclosed explicitly via
`outputTruncated`, `partial`, and `cuts` rather than silently clipped.

Reports state adapter coverage and partial-pass gaps. `sourceRef` captures Git
commit and dirty state; missing metadata is null. A warning flags unignored
`.mnogovid/` output. Generated/minified directories and files are excluded from
discovery; lockfiles remain available for SCA.
See [findings schema](../../docs/findings-schema.md) for contracts and attribution.

Every scan writes a new report bundle to:

```text
<project>/.mnogovid/code-scanner/<timestamp>/
  result.md
  findings.json
  results.sarif
```

The Markdown report is reader-first:

1. **Verdict** — whether action or human review is needed and whether scan
   coverage is incomplete.
2. **Changes since previous run** — new, resolved, and persisting findings
   compared by fingerprint against the latest prior run.
3. **What needs attention** — one item per finding with scanner, location,
   severity, AI assessment, and a detailed explanation.
4. **Disagreements and retracted host-AI claims** — explicit comparison when
   host-AI triage and independent `agentReview` disagree.
5. **Scan coverage** — completed, incomplete, and failed scanners.
6. **Coverage gaps** — a concrete recovery step and a short redacted
   diagnostic when a scanner did not produce usable output.

For AI and agent modes, every scanner finding must have a detailed AI note.
The report cannot finalize with an approved but unrecorded AI or agent stage.

## Initialize a project profile manually

Initialization only discovers the project and checks which scanner executables
are available; it does not run a scan, install software, or use the network.

```bash
python3 /path/to/mnogovid-code-scanner/scripts/init.py /path/to/project --json
```

To create the optional local profile and record that network scanners may be
considered later:

```bash
python3 /path/to/mnogovid-code-scanner/scripts/init.py /path/to/project --json --write --allow-network
```

The command prints missing executables and package-manager installation
templates. It never installs them. The unified workflow is preferred because it
also validates the existing profile and binds every execution to a recorded
preview.

## Develop and update the Codex plugin

After changing this local plugin, validate it and bump its normal semantic
version before publishing:

```bash
python3 /path/to/plugin-creator/scripts/validate_plugin.py /path/to/mnogovid-code-scanner
```

Publish the updated marketplace source, then reinstall the plugin:

```bash
codex plugin add mnogovid-code-scanner@<marketplace-name>
```

Start a new Codex task after reinstalling so the updated skills and MCP tools
are loaded.

## Troubleshooting

- **Profile missing:** rerun the unified workflow and approve profile creation.
- **Profile invalid:** do not scan; inspect or deliberately replace it through
  the manual initializer.
- **Adapter missing:** install it through normal system administration, then
  restart the workflow; the plugin never installs tools.
- **MCP not visible:** reinstall/update the plugin and start a new Codex or
  Claude Code session. In OpenCode, confirm `opencode mcp list` shows it as
  connected after merging the example config.
- **No findings:** this is not proof that the workspace is secure; review
  skipped and failed adapters first.

## Safety model

Only allowlisted scanner executables run, always as an argv array without a
shell, and MCP tool calls validate arguments recursively against `inputSchema`
at runtime. AI receives the bounded payload produced by the MCP server. Strict-
redacted mode is the default; `trustedAi` may expand non-secret diagnostics
after separate consent. Surgical secret redaction masks `Authorization`/`Bearer`
headers, `Cookie`/`Set-Cookie`, session tokens, JWTs, URL embedded passwords,
GitHub (`ghp_`, `github_pat_`), GitLab (`glpat-`), Slack (`xox[baprs]-` and
webhooks), Discord webhooks, Stripe (`sk_`/`rk_`), Anthropic (`sk-ant-`),
OpenAI (`sk-`), SendGrid, Mailgun, Twilio, npm, PyPI, AWS (`AKIA`/`ASIA`),
Azure Storage keys, Google (`AIza`, `GOCSPX-`) tokens, PEM blocks, and
secret-bearing file paths in place while skipping obvious placeholders.
`security_ai_triage_payload` attaches deduplicated `secretMetadata` (secret
class, prefix, length, and per-session keyed HMAC fingerprint captured before
redaction in `run_one`/`security_ingest` and preserved across
`security_record_run`) plus explicit
`cuts` truncation notices so the model keeps deduplication context without
seeing raw secrets.

Indirect prompt-injection quarantine protects triage and policy review:
`security_ai_triage_payload` tags evidence with
`untrustedEvidenceEnvelope: "UNTRUSTED_SCANNER_EVIDENCE"` plus a per-run random
`evidenceFenceNonce`, defangs Unicode tag smuggling, bidi overrides, excessive
zero-width characters, chat-template tokens, and forged envelope markers, and
reports `injectionRisk` (`low`|`medium`|`high`) with `injectionSignals`
including SpikeStrip workflow/canary/false-lead/impossible-task patterns and
self-claimed `verdict_claim` strings. Server-side verdict floors hold AI
rejections whenever injection signals or hard evidence apply and reject notes
echoing planted hex canary markers. `security_resolve_policy` refuses symlinks
and out-of-root traversal, bounds file size, redacts secrets, and marks
resolved `SECURITY.md` contents `untrustedPolicyData: true`. OSV and KEV/EPSS/EUVD
advisory lookup requires separate network approval. The plugin never performs
automatic remediation.

Triage, verdict-floor, exploitation-priority, and policy-review design draws on
concepts from Cloudflare `security-audit-skill` (MIT), Alibaba
`open-code-review` (Apache-2.0), OpenAI `codex-security` (Apache-2.0),
BitterSecurity `Decepticon` (Apache-2.0), Sachin Sharma / `Claude-BugHunter`
(CC BY 4.0), and clean-room architectural ideas inspired by `CVEngine` (Fire/Smoke/Ice
heat, server-side floors, SpikeStrip/canary defense, metadata-preserving secret
redaction; no GPL code copied).

Licensed under the Apache License 2.0. See [LICENSE](LICENSE).
