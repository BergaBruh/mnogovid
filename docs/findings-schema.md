# Findings, SARIF, and CBOM schema

This document summarizes the machine-readable artifacts written by
`mnogovid-code-scanner` and `mnogovid-system-scanner` when a scan lifecycle is
finalized. Authoritative verdicts live in `findings.json`; Markdown report prose
(`result.md`) does not override them.

## Output bundle

- **Code scanner** (`<workspace>/.mnogovid/code-scanner/<unixtime>/`):
  - `result.md` — redacted Markdown report
  - `findings.json` — authoritative normalized findings, verdicts, urgency tiers, coverage, and regression diff
  - `results.sarif` — SARIF 2.1.0 with git provenance (`sourceRef`), `partialFingerprints`, CWE/STRIDE tags, `heat`, `floorHeld`, and non-failing coverage entries
- **System scanner** (`<report-directory>/.mnogovid/system-scanner/<timestamp>/`):
  - `result.md`, `findings.json`, `results.sarif`
  - `cbom.json` — CycloneDX 1.6 Cryptographic Bill of Materials recording observed TLS/SSH algorithms, `nistQuantumSecurityLevel`, endpoint crypto readiness states, and per-service algorithm dependencies

For remote SSH system scans, all four artifacts (`result.md`, `findings.json`,
`results.sarif`, `cbom.json`) are mirrored locally under `localReportDirectory`.

## `findings.json` record fields

| Field | Type | Description |
| --- | --- | --- |
| `fingerprint` | `string` | Stable 32-char SHA-256 prefix over root-cause identity (independent of run order and verdict). |
| `findingId` | `string \| null` | Per-run finding identifier preserved across AI/reviewer notes. |
| `adapter` | `string` | Allowlisted scanner adapter ID. |
| `title` | `string` | Redacted, defanged finding summary. |
| `location` | `string` | Source location, package identifier, or host socket/endpoint. |
| `scannerSeverity` | `string` | Raw severity reported by the scanner (`"review"` if omitted). |
| `heat` | `"fire" \| "smoke" \| "ice"` | Deterministic urgency tier ranking verified exploitation and hard evidence above raw CVSS. |
| `heatReason` | `string` | Short rationale explaining the assigned `heat` tier. |
| `hardEvidence` | `boolean` | `true` when scanner evidence itself directly proves a live/reproduced condition (e.g., provider-verified active secret, broken TLS/SSH protocol, unauthenticated probe response). |
| `hardEvidenceBasis` | `string` (optional) | Source of direct evidence when `hardEvidence` is `true`. |
| `planningOnly` | `boolean` (optional, system) | `true` for long-horizon items such as classical-only PQC key exchange so they stay in `ice` tier. |
| `verdict` | `"unassessed" \| "confirmed" \| "needs_validation" \| "rejected"` | Authoritative verdict. Legacy aliases (`true_positive`, `needs_review`, `false_positive`) are normalized on input. |
| `verdictSource` | `"host_ai_triage" \| "agent_review" \| null` | Source of the effective verdict (`agent_review` takes precedence over `host_ai_triage`). |
| `severity` | `string` (optional) | Present only on `confirmed` findings (`critical`, `high`, `medium`, `low`, `informational`). |
| `evidenceQuote` | `string` (optional) | Required for `confirmed`. |
| `blocker`, `validationPlan` | `string` (optional) | Required for `needs_validation`. |
| `reason` | `string` (optional) | Required for `rejected`. |
| `source`, `control`, `sink`, `boundary`, `counterevidence`, `proofGaps`, `policyBasis` / `negativeControl` | optional | Structured triage fields preserved when supplied. |
| `locationStatus` | `string` (optional, code) | Set to `"location_unverified"` when workspace verification cannot confirm the reported location. |
| `injectionRisk` | `"medium" \| "high"` (optional) | Present when untrusted evidence triggered prompt-injection or SpikeStrip detection. |
| `injectionSignals` | `string[]` (optional) | Matched signal names (e.g., `direct_override`, `workflow_order`, `echo_marker`, `impossible_task`, `false_lead`, `verdict_claim`). |
| `floorHeld` | `boolean` (optional) | `true` when a server-side verdict floor held an AI `rejected` attempt at `needs_validation`. |
| `floorReason` | `string` (optional) | Why the server floor held the rejection. |
| `originalAiVerdict` | `string` (optional) | Original AI verdict before the floor override (`"rejected"`). |
| `disputed` | `boolean` (optional) | Set to `true` when a server floor holds an AI rejection. |
| `priorVerdict` | `object` (optional) | Latest prior verdict for the same `fingerprint`, including `reportId`, `verdict`, and `suppressible`. |
| `suppressedByPrior` | `boolean` (optional) | `true` only when the current record is `unassessed`, prior verdict was `rejected`, and `suppressible` is `true` (no `floorHeld` and no `medium`/`high` `injectionRisk`). |
| `disagreement` | `object` (optional) | Records `{hostAi, agentReview, retracted}` (code) or `{hostAi, agentReview}` (system) when independent review disagrees with host-AI triage. |

## Quarantine, truncation, and redaction envelopes

MCP payload responses (`security_ai_triage_payload`, `system_ai_triage_payload`,
`system_read_run`, `system_drift_diff`, `system_ingest`) apply:

- `untrustedEvidenceEnvelope`: `"UNTRUSTED_SCANNER_EVIDENCE"`
- `evidenceFenceNonce`: per-run random hex nonce paired with `evidenceFenceStart` and `evidenceFenceEnd`
- `injectionRisk` / `injectionSignals`: prompt-injection and SpikeStrip detection; planted hex canary echoing is rejected only when `echo_marker` is present (skipping internal IDs and labeled commit/SHA/digest values)
- `cuts`: explicit list of truncated outputs, capped findings/observations, page limits, or withheld secret-path items (must be treated as **unknown, NOT absent**)
- `secretMetadata`: deduplicated non-secret entries `{kind, prefix, length, fingerprint, count}` where `fingerprint` is an 8-hex-char per-session keyed HMAC-SHA256 prefix (never raw secrets)

## Advisory and exploitation intelligence

When `allowNetwork=true`, `security_advisory_lookup` and `system_advisory_lookup`
query OSV (plus distro-scoped ecosystems and Red Hat Security Data for backport
classification in system scanner) and enrich CVEs with CISA KEV, FIRST EPSS, and
ENISA EUVD (gracefully recording HTTP 403/429/network errors without failing the
entire lookup). Passing `workspace` + `runId` (code) or `reportDirectory` +
`runId` (system) persists `exploitIntel` on the active run so `heat` scoring in
`findings.json` and `result.md` reflects real-world exploitation.

## `cbom.json` (CycloneDX 1.6, system scanner)

- `bomFormat`: `"CycloneDX"`, `specVersion`: `"1.6"`
- `components[]`: `cryptographic-asset` entries with `primitive` and `nistQuantumSecurityLevel`
- `services[]`: observed SSH/TLS endpoints with `mnogovid:cryptoState` (`broken` | `classical` | `supported` | `ready` | `not_measured`) and `mnogovid:adapter`
- `dependencies[]`: each service `bom-ref` depends strictly on the cryptographic algorithms observed for that endpoint

## Attribution

Methodology draws on Cloudflare `security-audit-skill` (MIT), Alibaba
`open-code-review` (Apache-2.0), OpenAI `codex-security` (Apache-2.0),
BitterSecurity `Decepticon` (Apache-2.0), Sachin Sharma / `Claude-BugHunter`
(CC BY 4.0), and clean-room architectural ideas inspired by `CVEngine`
(no GPL-3.0 code copied). Both Mnogovid plugins are licensed under Apache-2.0.
