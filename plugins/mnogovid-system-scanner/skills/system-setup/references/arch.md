# Setup reference: Arch Linux family (`pacman`)

Load trigger: `doctor.host.osFamily == "arch"` (Arch Linux, Manjaro,
EndeavourOS, CachyOS, Garuda, Artix, ArcoLinux).

**Rolling-release rule:** Never propose partial upgrades (`pacman -Sy <pkg>`).
Always use `sudo pacman -S --needed <pkg>`. If the local package database is
out of date and sync fails, explain that Arch requires a full upgrade
(`sudo pacman -Syu`) and ask separately before running it, since upgrading the
kernel or libraries may require a reboot or service restarts.

**AUR rule:** Packages marked `aur` are community-maintained PKGBUILDs, not
official Arch repository packages. Never invoke an AUR helper (`yay`, `paru`)
silently. Always label provenance, recommend inspecting the `PKGBUILD` before
building, and require explicit separate approval.

## Package map

| Adapter | Package | Source tier | Notes |
| --- | --- | --- | --- |
| `lynis` | `lynis` | `official` (`[extra]`) | Runs without mandatory setup. |
| `clamav` | `clamav` | `official` (`[extra]`) | Requires `freshclam` setup (see below). |
| `rkhunter` | `rkhunter` | `official` (`[extra]`) | See Arch `SCRIPTWHITELIST` note below. |
| `trivy-rootfs`, `trivy-image` | `trivy` | `official` (`[extra]`) | Downloads vulnerability DB on scan (network). |
| `testssl-local` | `testssl.sh` | `official` (`[extra]`) | TLS crypto audit. |
| `audit-rules` | `audit` | `official` (`[extra]`) | Enable `auditd` and load rules (see below). |
| `fail2ban-status` | `fail2ban` | `official` (`[extra]`) | Configure `jail.local` and enable service. |
| `apparmor-status` | `apparmor` | `official` (`[extra]`) | Requires kernel `lsm=` boot parameter to enforce. |
| `selinux-status` | `selinux-python` | `unknown` | Arch does not enable SELinux by default; rarely applicable. |
| `file-capabilities` | `libcap` | `official` (`[extra]`) | Provides `getcap`. |
| `listeners` | `iproute2` | `official` (`[core]`) | Provides `ss`. |
| `nftables` | `nftables` | `official` (`[extra]`) | Firewall inspection. |
| `iptables` | `iptables` | `official` (`[core]`) | Legacy/netfilter inspection. |
| `ufw` | `ufw` | `official` (`[extra]`) | Only if UFW is used. |
| `kernel-modules` | `kmod` | `official` (`[core]`) | Provides `lsmod`. |
| `sshd-config` | `openssh` | `official` (`[core]`) | Only if host runs SSH server. |
| `sysctl-security` | `procps-ng` | `official` (`[core]`) | Provides `sysctl`. |
| `journal-warnings`, `systemd-*` | `systemd` | `official` (`[core]`) | Normally preinstalled. |
| `nmap-local` | `nmap` | `official` (`[extra]`) | Active probe requires separate scan consent. |
| `tshark-summary` | `wireshark-cli` | `official` (`[extra]`) | Provides `tshark` without GUI. |
| `openssl-pqc-probe` | `openssl` | `official` (`[core]`) | Verify OpenSSL version supports `X25519MLKEM768` for PQC checks. |
| `ai-endpoint-probe` | `curl` | `official` (`[core]`) | Localhost AI metadata checks. |
| `docker-*` | `docker` | `official` (`[extra]`) | Offer only if Docker is wanted/present. |
| `podman-containers` | `podman` | `official` (`[extra]`) | Offer only if Podman is wanted/present. |
| `nginx-config` | `nginx` | `official` (`[extra]`) | Offer only if Nginx is present. |
| `apache-config` | `apache` | `official` (`[extra]`) | Note: adapter executes `apache2ctl -t`; Arch ships `apachectl`. |
| `mysql-status` | `mariadb-clients` | `official` (`[extra]`) | Client only; offer when MySQL/MariaDB is detected. |
| `postgres-status` | `postgresql` | `official` (`[extra]`) | Client only; offer when PostgreSQL is detected. |
| `redis-info` | `redis` | `official` (`[extra]`) | Client only; offer when Redis is detected. |
| `chkrootkit` | `chkrootkit` | `aur` | Not in `[core]`/`[extra]`; review PKGBUILD first. |
| `aide` | `aide` | `aur` | Not in `[core]`/`[extra]`; review PKGBUILD first. |
| `needrestart` | `needrestart` | `aur` | Not in `[core]`/`[extra]`; review PKGBUILD first. |
| `osquery` | `osquery` | `aur` | Not in `[core]`/`[extra]`; review PKGBUILD first. |
| `grype-image` | `grype` / `grype-bin` | `aur` | Not in `[core]`/`[extra]`; review PKGBUILD first. |
| `dockle-image` | `dockle` / `dockle-bin` | `aur` | Not in `[core]`/`[extra]`; review PKGBUILD first. |
| `kube-bench` | (release binary) | `release-binary` | Not in official repos; Kubernetes nodes only. |
| `sshamble-local` | (Go / release binary) | `release-binary` | Not in official repos; official `runZeroInc/sshamble`. |

Skip `debsecan`, `debsums`, `host-packages-dpkg`, `rpm-verify`, and
`host-packages-rpm` (`wrong_distro_family`).

## Per-tool installation and configuration

Require separate explicit approval before **every** command below. Back up any
existing configuration file before modifying it.

### Official repository installs (`pacman`)

Install only the selected official packages:

```bash
sudo pacman -S --needed <package>
```

### ClamAV (`clamav`)

1. Install:
   ```bash
   sudo pacman -S --needed clamav
   ```
2. Review `/etc/clamav/freshclam.conf` (ensure no active `Example` line blocks
   updates).
3. Download signatures (network):
   ```bash
   sudo freshclam
   ```
4. Automatic updates: Arch ships `clamav-freshclam.service` (daemon polling
   frequently) and `clamav-freshclam-once.timer` (scheduled one-shot runs).
   **Caveat:** On workstations or machines that reboot often,
   `clamav-freshclam.service` triggers an update check on each boot and can hit
   ClamAV CDN rate limits (HTTP 429/403). Prefer
   `clamav-freshclam-once.timer` for frequently rebooted hosts, or ask the
   operator which unit they want:
   ```bash
   sudo systemctl enable --now clamav-freshclam-once.timer
   ```
   Official guide: https://docs.clamav.net/manual/Usage/SignatureManagement.html
   (upstream: https://github.com/Cisco-Talos/clamav).
   Third-party mirror caveat: https://clamav-mirror.ru/ is user-suggested and
   not an official verified source; mention it only as an optional alternative
   requiring separate approval, verify authenticity/freshness via ClamAV
   mechanisms, and never copy destructive commands or edit mirror settings
   automatically.

### rkhunter (`rkhunter`)

1. Install:
   ```bash
   sudo pacman -S --needed rkhunter
   ```
2. Update signatures (network) and, **only on a known-clean host**, initialize
   the file-properties database:
   ```bash
   sudo rkhunter --update
   sudo rkhunter --propupd
   ```
3. Arch note: default checks often warn on distro wrapper scripts such as
   `egrep`, `fgrep`, and `ldd`. Review them before considering any
   `SCRIPTWHITELIST` entries in `/etc/rkhunter.conf`.

### AIDE (`aide`, AUR)

**Provenance + safety gates:** `aide` is in the **AUR** (not official Arch
repos). Ask explicitly (1) whether the operator wants to inspect and build the
AUR package, and (2) whether the host is known-clean. Never initialize a
baseline on a potentially compromised host, and never overwrite an existing
`/var/lib/aide/aide.db`.

After the operator installs `aide` from a reviewed PKGBUILD:

1. Validate config (official docs: https://aide.github.io/doc/):
   ```bash
   sudo aide -D
   ```
2. Only after confirming a clean host and no existing trusted baseline:
   ```bash
   sudo aide --init
   sudo mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
   ```
   (Confirm the actual output path in `/etc/aide.conf` before moving.)

### Auditd (`audit`)

1. Install:
   ```bash
   sudo pacman -S --needed audit
   ```
2. Place custom audit rules under `/etc/audit/rules.d/`, load them, and enable
   the service:
   ```bash
   sudo augenrules --load
   sudo systemctl enable --now auditd
   ```

### Fail2ban (`fail2ban`)

1. Install:
   ```bash
   sudo pacman -S --needed fail2ban
   ```
2. Do not edit `/etc/fail2ban/jail.conf` (avoids `.pacnew` conflicts on
   upgrades). Create `/etc/fail2ban/jail.local` (back up if it exists) with
   explicit approval:
   ```ini
   [sshd]
   enabled = true
   backend = systemd
   ```
3. Validate and enable:
   ```bash
   sudo fail2ban-client -t
   sudo systemctl enable --now fail2ban
   ```

### Trivy (`trivy`)

Available in `[extra]` directly (no vendor repo needed):

```bash
sudo pacman -S --needed trivy
```

Note that `trivy-rootfs` and `trivy-image` download the vulnerability database
over the network at scan time (requiring separate network consent during the
scan).

### Other tools (`lynis`, `wireshark-cli`, `testssl.sh`, `nmap`, `apparmor`, `apache`)

- Install only selected official packages with `sudo pacman -S --needed <package>`.
- For `apparmor`, note that enabling enforcement requires kernel boot parameters
  (`lsm=...`); check `/sys/kernel/security/apparmor` and ArchWiki before
  changing bootloader config.
- For `apache`, note that Arch ships `apachectl`, whereas the `apache-config`
  adapter invokes `apache2ctl -t`. Do not create symlinks silently; report the
  mismatch as a compatibility gap.

## Post-setup verification (read-only)

After running approved commands, re-run `system_bootstrap` with
`createProfile=false`. Useful read-only spot checks (only with approval if
run via shell):

- ClamAV signatures: `ls -lh /var/lib/clamav`
- AIDE DB (if installed): `ls -lh /var/lib/aide/aide.db*` and `sudo aide -D`
- Auditd status: `sudo auditctl -s`
- Fail2ban status: `sudo fail2ban-client status`
- AppArmor status (if active): `sudo aa-status`
