# Setup reference: Debian / Ubuntu family (`apt-get`)

Load trigger: `doctor.host.osFamily == "debian"` (Debian, Ubuntu, Linux Mint,
Pop!_OS, Kali, Raspbian, Devuan, Proxmox).

Verify package availability with the operator before installing if a release
is very old, minimal, or uses custom mirrors. Do not run `apt-get install -y`
silently; ask for explicit approval per command and show whether `apt-get
update` will run first.

## Package map

| Adapter | Package (`apt-get`) | Source tier | Notes |
| --- | --- | --- | --- |
| `lynis` | `lynis` | `official` | Runs without mandatory setup. |
| `clamav` | `clamav`, `clamav-freshclam` | `official` | Requires signature setup (see below). |
| `rkhunter` | `rkhunter` | `official` | Debian/Ubuntu disable `--update` by default (see below). |
| `chkrootkit` | `chkrootkit` | `official` | Runs without mandatory setup. |
| `aide` | `aide` | `official` | Requires config and clean-host baseline (see below). |
| `debsecan` | `debsecan` | `official` | Refreshing feed uses network; Debian/Ubuntu only. |
| `debsums` | `debsums` | `official` | Debian/Ubuntu only. |
| `needrestart` | `needrestart` | `official` | Detects outdated kernel and un-reloaded libs. |
| `audit-rules` | `auditd` | `official` | Enable service and load rules (see below). |
| `fail2ban-status` | `fail2ban` | `official` | Configure `jail.local` and enable service (see below). |
| `apparmor-status` | `apparmor-utils` | `official` | Useful only when AppArmor is active in kernel. |
| `selinux-status` | `policycoreutils` | `official` | Rarely needed on default AppArmor hosts. |
| `file-capabilities` | `libcap2-bin` | `official` | Provides `getcap`. |
| `listeners` | `iproute2` | `official` | Provides `ss`. |
| `nftables` | `nftables` | `official` | Firewall inspection. |
| `iptables` | `iptables` | `official` | Legacy/netfilter inspection. |
| `ufw` | `ufw` | `official` | Only if UFW is used. |
| `kernel-modules` | `kmod` | `official` | Provides `lsmod`. |
| `sshd-config` | `openssh-server` | `official` | Only if host runs SSH server. |
| `sysctl-security` | `procps` | `official` | Provides `sysctl`. |
| `journal-warnings`, `systemd-*` | `systemd` | `official` | Normally preinstalled. |
| `nmap-local` | `nmap` | `official` | Active probe requires separate scan consent. |
| `tshark-summary` | `tshark` | `official` | May prompt via debconf for non-root capture. |
| `testssl-local` | `testssl.sh` | `official` | TLS crypto audit. |
| `openssl-pqc-probe` | `openssl` | `official` | Verify OpenSSL version supports `X25519MLKEM768` for PQC checks. |
| `ai-endpoint-probe` | `curl` | `official` | Localhost AI metadata checks. |
| `docker-*` | `docker.io` | `official` | Offer only if Docker is wanted/present. |
| `podman-containers` | `podman` | `official` | Offer only if Podman is wanted/present. |
| `nginx-config` | `nginx` | `official` | Offer only if Nginx is present. |
| `apache-config` | `apache2` | `official` | Offer only if Apache is present. |
| `mysql-status` | `mariadb-client` | `official` | Client only; offer when MySQL/MariaDB is detected. |
| `postgres-status` | `postgresql-client` | `official` | Client only; offer when PostgreSQL is detected. |
| `redis-info` | `redis-tools` | `official` | Client only; offer when Redis is detected. |
| `mongodb-status` | `mongodb-mongosh` | `vendor-repo` | Verify official MongoDB repo for this release. |
| `clickhouse-version` | `clickhouse-client` | `official` | Verify availability for this Debian/Ubuntu release. |
| `trivy-rootfs`, `trivy-image` | `trivy` | `vendor-repo` | Aqua Security official APT repo (see below). |
| `osquery` | `osquery` | `vendor-repo` | Official `pkg.osquery.io` APT repo (see below). |
| `grype-image` | (release binary / Snap) | `release-binary` | Not in standard APT; verify Anchore release or Ubuntu Snap. |
| `dockle-image` | (release binary) | `release-binary` | Not in standard APT; download official GitHub release + verify checksum. |
| `kube-bench` | (release `.deb`) | `release-binary` | Kubernetes nodes only; official Aqua Security `.deb` release + checksum. |
| `sshamble-local` | (Go / release binary) | `release-binary` | Not in standard APT; official `runZeroInc/sshamble` source or release. |

Skip `rpm-verify` and `host-packages-rpm` (`wrong_distro_family`).

## Per-tool installation and configuration

Require separate explicit approval before **every** command below. Back up any
existing configuration file before modifying it.

### Index refresh (once before APT installs)

```bash
sudo apt-get update
```

### ClamAV (`clamav`, `clamav-freshclam`)

1. Install:
   ```bash
   sudo apt-get install clamav clamav-freshclam
   ```
2. Check `/etc/clamav/freshclam.conf` (back up before editing if modifying):
   ensure no active `Example` line blocks updates.
3. Official signature update (network download; stop daemon first so DB lock
   does not conflict):
   ```bash
   sudo systemctl stop clamav-freshclam
   sudo freshclam
   sudo systemctl enable --now clamav-freshclam
   ```
   Official guide: https://docs.clamav.net/manual/Usage/SignatureManagement.html
   (upstream: https://github.com/Cisco-Talos/clamav).
   Third-party mirror caveat: https://clamav-mirror.ru/ is user-suggested and
   not an official verified source; mention it only as an optional alternative
   requiring separate approval, verify authenticity/freshness via ClamAV
   mechanisms, and never copy destructive commands or edit mirror settings
   automatically.

### AIDE (`aide`)

**Safety gate:** Ask explicitly whether the host is known-clean. Never
initialize a baseline on a potentially compromised host, and never overwrite an
existing `/var/lib/aide/aide.db`.

1. Install:
   ```bash
   sudo apt-get install aide
   ```
2. Review `/etc/aide/aide.conf` (official docs: https://aide.github.io/doc/)
   and regenerate the merged config if edited:
   ```bash
   sudo update-aide.conf
   ```
3. Only after confirming a clean host and no existing trusted baseline:
   ```bash
   sudo aideinit
   sudo mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
   ```
   (Confirm the exact output path printed by `aideinit`, since some Debian/Ubuntu
   releases write `aide.db.new` directly under `/var/lib/aide/`.)

### rkhunter (`rkhunter`)

1. Install:
   ```bash
   sudo apt-get install rkhunter
   ```
2. Debian/Ubuntu ship `/etc/rkhunter.conf` with updates disabled
   (`WEB_CMD="/bin/false"`, `MIRRORS_MODE=1`, `UPDATE_MIRRORS=0`), causing
   `Invalid WEB_CMD configuration option` on `--update`. If the user wants
   network updates, back up `/etc/rkhunter.conf` and update those three keys:
   ```bash
   sudo cp -a /etc/rkhunter.conf /etc/rkhunter.conf.bak
   ```
   Set:
   ```text
   MIRRORS_MODE=0
   UPDATE_MIRRORS=1
   WEB_CMD=""
   ```
   (Empty quotes let rkhunter detect `curl` or `wget`; do not leave a space
   inside quotes and do not comment the line out.)
   Optionally note `/etc/default/rkhunter` (`APT_AUTOGEN="yes"` avoids stale
   file-property warnings after routine `apt` upgrades).
3. Update signatures (network) and, **only on a known-clean host**, initialize
   the file-properties database:
   ```bash
   sudo rkhunter --update
   sudo rkhunter --propupd
   ```

### Auditd (`auditd`)

1. Install:
   ```bash
   sudo apt-get install auditd
   ```
2. Place custom audit rules under `/etc/audit/rules.d/` (for example, ask
   before adding any baseline rule file), compile/load them, and enable the
   service:
   ```bash
   sudo augenrules --load
   sudo systemctl enable --now auditd
   ```

### Fail2ban (`fail2ban`)

1. Install:
   ```bash
   sudo apt-get install fail2ban
   ```
2. Never edit `/etc/fail2ban/jail.conf` directly. Create
   `/etc/fail2ban/jail.local` (back up if it already exists) with explicit
   approval. On Debian 12+ and Ubuntu 24.04+ where `/var/log/auth.log` may be
   absent, set `backend = systemd` under `[DEFAULT]` or `[sshd]`.
   Example minimal `[sshd]` override:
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

### Trivy (`trivy`, official Aqua Security APT repo)

Label clearly as `vendor-repo` and ask separate approval before adding the
repository and GPG keyring. Docs:
https://trivy.dev/latest/getting-started/installation/

1. Install prerequisites:
   ```bash
   sudo apt-get install wget apt-transport-https gnupg lsb-release
   ```
2. Add Aqua Security keyring and repo:
   ```bash
   wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
   echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
   ```
   (Verify the URL and signed-by path against Trivy's current docs if needed.)
3. Install:
   ```bash
   sudo apt-get update
   sudo apt-get install trivy
   ```

### osquery (`osquery`, official `pkg.osquery.io` APT repo)

Label clearly as `vendor-repo`. Do not use blind shell installers. Consult the
official Linux install guide to verify the current repository line and GPG key
for the target Debian/Ubuntu release before proposing repo commands:
https://osquery.readthedocs.io/en/stable/installation/install-linux/

### Other tools (`lynis`, `chkrootkit`, `debsecan`, `debsums`, `needrestart`, `tshark`, `testssl.sh`, `nmap`, `apparmor-utils`)

- Install only the selected tools with `sudo apt-get install <package>`.
- For `tshark`, warn that the package may ask via debconf whether non-root
  users may capture packets; keep default conservative settings unless the
  operator explicitly asks otherwise.
- For `apparmor-utils`, confirm AppArmor is present in `doctor.host.surfaces`
  first.

## Post-setup verification (read-only)

After running approved commands, re-run `system_bootstrap` with
`createProfile=false`. Useful read-only spot checks (only with approval if
run via shell):

- ClamAV signatures: `ls -lh /var/lib/clamav`
- AIDE config/DB: `ls -lh /var/lib/aide/aide.db*` and `sudo aide --config-check`
- Auditd status: `sudo auditctl -s`
- Fail2ban status: `sudo fail2ban-client status`
