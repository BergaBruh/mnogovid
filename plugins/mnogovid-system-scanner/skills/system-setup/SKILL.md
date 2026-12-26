---
name: system-setup
description: Offer and perform consent-gated, OS-aware installation and configuration of missing Mnogovid System Scanner tools between bootstrap discovery and scan-group selection.
---

# Linux scanner setup and configuration

Use this skill after `system_bootstrap` detects the target OS and before
presenting scan groups (`system_plan.groups`). It reads `doctor` and
`installationGuide` (`osFamily`, `distroId`, `distroVersion`,
`preferredPackageManager`, `missingAdapters`, and `configAttentionAdapters`),
filters out irrelevant adapters, and optionally installs and configures tools
one approved command at a time via the host shell or SSH.

The Mnogovid MCP server (`system_mcp.py`) stays strictly read-only and
allowlisted. Package installation and config edits never run through MCP tools
and never run inside `system-orchestrator` (`commandExecutionPolicy: "off"`).
If invoked from `system-orchestrator`, print the tailored commands and hand
execution back to the main agent session or the operator.

## Reference files — load before proposing commands

Load the matching file before proposing or executing any install or
configuration command for that OS family:

- `osFamily == "debian"` (Debian, Ubuntu, Linux Mint, Pop!_OS, Kali, Raspbian,
  Devuan, Proxmox) — load [references/debian.md](references/debian.md).
- `osFamily == "rhel"` (Fedora, RHEL, CentOS, AlmaLinux, Rocky, Oracle Linux,
  Amazon Linux) — load [references/rhel.md](references/rhel.md).
- `osFamily == "arch"` (Arch Linux, Manjaro, EndeavourOS, CachyOS, Garuda,
  Artix) — load [references/arch.md](references/arch.md).
- `osFamily` in `{"suse", "alpine", "unknown"}` — no distro reference ships
  here yet. State that explicitly, show only `installationGuide.missingAdapters`
  candidate package names and `packageManagers[].commandTemplate`, and verify
  against official distro or vendor documentation before proposing commands.

Do not improvise distro-specific commands without loading the matching
reference file when one exists.

## Workflow

1. **Read bootstrap discovery output.** Inspect `doctor.host` (`os`,
   `osFamily`, `surfaces`, `containerRuntimes`, `serviceHints`,
   `aiServiceHints`) and `doctor.installationGuide` (`preferredPackageManager`,
   `missingAdapters`, `configAttentionAdapters`). Never run Bash, `ssh`,
   `which`, or `command -v` to redo discovery.
2. **Load the matching OS reference** (see above).
3. **Present one grouped readiness summary before asking what to scan:**
   - Detected OS (`pretty_name`, `osFamily`, `distroId`, `distroVersion`,
     `preferredPackageManager`).
   - **Missing installable tools** (`installable == true`), grouped by scan
     group (`host`, `malware`, `integrity`, `containers`, `services`,
     `network`, `traffic`), showing `sourceTier` (`official`, `epel`,
     `vendor-repo`, `release-binary`, `aur`, `unknown`) and whether follow-up
     configuration is needed (`setup.configRequired`).
   - **Installed tools needing configuration checks**
     (`configAttentionAdapters`, such as `clamav`, `aide`, `rkhunter`,
     `audit-rules`, `fail2ban-status`). Executable presence does not prove
     signatures, baselines, rules, or jails are ready.
   - **Skipped entries** (`installable == false`) with their `skipReason`:
     - `missing_sudo`: binary already exists; do not reinstall it. Report the
       privilege gap only.
     - `wrong_distro_family`: omit from install offers (for example,
       `debsecan`/`debsums` on Arch or RHEL, `rpm-verify` on Debian/Ubuntu).
     - `runtime_not_detected` / `service_not_detected`: omit unless the user
       explicitly asks to install or probe them.
4. **Ask what the user wants to set up.** Offer clear choices:
   - Install/configure selected missing tools or groups.
   - Configure already-installed tools from `configAttentionAdapters`.
   - Skip setup and proceed directly to scan-group selection with explicit
     partial coverage.
   If the user declines or runs unattended without explicit approvals, skip
   setup and continue to scope selection.
5. **Execute one approved command at a time** (main agent session only):
   - Show the **exact literal command** and explain its side effects (package
     install, external repo added, network download, config edit, baseline
     creation, or service enable/start).
   - Wait for an **explicit, unambiguous yes** for that single command. Choosing
     a tool or group does not pre-approve its commands.
   - Never run blind piped installers (`curl ... | sh` or `wget -O- | sh`).
   - Back up an existing config file before editing it (for example,
     `sudo cp -a /path/file /path/file.bak`), and show the exact lines or keys
     to change.
   - For **local targets**, run the approved command via the host shell tool.
   - For **remote targets**, run only via `ssh` with the exact user-supplied
     target (`alias`, `user@host`, or `user@host:port`) and optional
     `identityFile` path (`-i <path>`), with `-o ForwardAgent=no -o ForwardX11=no`.
     Never read `~/.ssh/config`, never read or print private key contents, and
     never mix local and remote targets in one lifecycle.
   - Report the exit code and concise stdout/stderr. Stop and ask before
     retrying if a command fails; never chain silent workarounds.
6. **Re-run bootstrap to verify readiness.** After any install or config step,
   call `system_bootstrap(reportDirectory, createProfile=false)` (via
   `system_remote_call` for remote targets). Summarize what changed:
   - newly available adapters,
   - still missing adapters,
   - installed tools whose configuration/data still needs verification.
   Then proceed to **Scope** (`system_plan.groups`).

## Hard safety boundaries

- **AIDE baseline:** Never initialize an AIDE baseline (`aideinit` / `aide --init`)
  on a potentially compromised host, and never overwrite an existing baseline.
  Always ask explicitly whether the host is known-clean before proposing init.
  Official docs: https://aide.github.io/doc/ (upstream:
  https://github.com/aide/aide).
- **rkhunter baseline:** Run `rkhunter --propupd` only on a known-clean trusted
  host. Explain that `rkhunter --update` fetches data over the network.
- **ClamAV signatures:** Explain that `freshclam` downloads signatures over the
  network and requires a valid config without the `Example` line. Official docs:
  https://docs.clamav.net/manual/Usage/SignatureManagement.html (upstream:
  https://github.com/Cisco-Talos/clamav). https://clamav-mirror.ru/ is a
  user-suggested third-party mirror, not a verified official source: mention it
  only as an optional alternative after separate operator approval, verify
  database authenticity and freshness with ClamAV's supported mechanisms, and
  never copy destructive commands or change mirror configuration automatically.
- **No sudoers changes:** Do not generate, propose, or edit `/etc/sudoers` or
  `/etc/sudoers.d/*`. Privilege requirements stay with the operator.
- **No sudo passwords:** Never ask for, store, or echo a sudo password.
- **Provenance gates:** Label `epel`, `vendor-repo`, `release-binary`, and
  `aur` explicitly as non-core sources. Verify GPG keys, checksums, or PKGBUILDs
  before adding repositories, installing downloaded binaries, or building AUR
  packages; require separate approval for each.
- **No unprompted service restarts:** Do not restart existing production
  services (`sshd`, `nginx`, `apache2`/`httpd`, databases) without separate
  approval and an impact note.
- **MCP boundary unchanged:** Installing tools never grants scanner consent.
  Scanning still goes exclusively through `system_virtual_run`, per-command
  approval, and `system_run` after scope and mode selection.

## Pre-flight check before moving to Scope

Before handing off to scan-group selection, verify:
1. Matching OS reference file was loaded (or `suse`/`alpine`/`unknown` fallback
   was stated).
2. Every executed command had its own prior approval and recorded exit code.
3. No `sudoers` files were created or modified, and no AIDE/`rkhunter` baseline
   was initialized without confirming a clean host.
4. `system_bootstrap` was rerun if anything changed, and remaining gaps are
   stated explicitly.

## Tool discovery and recovery

Before calling an MCP tool, resolve its exact callable name and input schema
from the current session's available tools. Names in this document are logical
MCP operation names; the client may expose them with a server/plugin prefix.
Use the exposed name verbatim. Do not manufacture prefixes, hyphenated aliases,
or a tool named `registry_record`.

After "No such tool available" or an unknown-tool response:
1. Preserve the target, approvals, `runId`, `jobId`, and last confirmed result.
2. Check the current tool inventory once using the client's registered
   discovery facility if available (never call `tools/list` as a tool).
3. Retry only when an exact matching tool and schema are available. For remote
   targets, keep `system_remote_call`, `identityFile`, target, and report
   directories unchanged.
4. If the tool remains absent, stop and ask the user to reconnect/reload the
   plugin. Do not fall back to Bash, raw SSH, or direct state-file edits for
   MCP scanner lifecycle calls.
