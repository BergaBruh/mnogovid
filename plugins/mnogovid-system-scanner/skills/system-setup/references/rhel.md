# Setup reference: Fedora / RHEL / AlmaLinux / Rocky family (`dnf` / `yum`)

Load trigger: `doctor.host.osFamily == "rhel"` (Fedora, RHEL, CentOS,
AlmaLinux, Rocky Linux, Oracle Linux, Amazon Linux, Nobara).

On **RHEL / AlmaLinux / Rocky / CentOS**, several security packages live in
**EPEL** (`epel-release`), not the base OS repositories. On **Fedora**, most
of those packages are in standard Fedora repos. On older RHEL/CentOS without
`dnf`, substitute `yum`. Verify repo availability before proposing installs,
and ask for explicit approval per command.

## Package map

| Adapter | Package (`dnf` / `yum`) | Source tier | Notes |
| --- | --- | --- | --- |
| `lynis` | `lynis` | `epel` (`official` on Fedora) | Runs without mandatory setup. |
| `clamav` | `clamav`, `clamav-update` | `epel` (`official` on Fedora) | `clamav-update` provides `freshclam` / `clamav-freshclam`. |
| `rkhunter` | `rkhunter` | `epel` (`official` on Fedora) | Needs `--update` and clean-host `--propupd`. |
| `chkrootkit` | `chkrootkit` | `epel` (`official` on Fedora) | Verify availability for your RHEL/Fedora release. |
| `aide` | `aide` | `epel` (`official` on Fedora) | Needs `/etc/aide.conf` review and clean-host init. |
| `rpm-verify` | `rpm` | `official` | Normally preinstalled. |
| `host-packages-rpm` | `rpm` | `official` | Normally preinstalled. |
| `needrestart` | `needrestart` | `official` | Verify availability for your release (RHEL may use `needs-restarting`). |
| `audit-rules` | `audit` | `official` | Enable `auditd` and load rules (see below). |
| `fail2ban-status` | `fail2ban` | `epel` (`official` on Fedora) | Configure `jail.local` and enable service. |
| `selinux-status` | `policycoreutils` | `official` | Provides `sestatus` (standard on RHEL/Fedora). |
| `apparmor-status` | `apparmor-utils` | `official` | Usually inapplicable on SELinux-default hosts. |
| `file-capabilities` | `libcap` | `official` | Provides `getcap`. |
| `listeners` | `iproute` | `official` | Provides `ss`. |
| `nftables` | `nftables` | `official` | Firewall inspection. |
| `iptables` | `iptables` | `official` | Legacy/netfilter inspection. |
| `ufw` | `ufw` | `official` | Usually replaced by `firewalld`/`nftables`. |
| `kernel-modules` | `kmod` | `official` | Provides `lsmod`. |
| `sshd-config` | `openssh-server` | `official` | Only if host runs SSH server. |
| `sysctl-security` | `procps-ng` | `official` | Provides `sysctl`. |
| `journal-warnings`, `systemd-*` | `systemd` | `official` | Normally preinstalled. |
| `nmap-local` | `nmap` | `official` | Active probe requires separate scan consent. |
| `tshark-summary` | `wireshark-cli` | `official` | Provides `tshark` without GUI. |
| `testssl-local` | `testssl` | `epel` (`official` on Fedora) | Note package name is `testssl`, not `testssl.sh`. |
| `openssl-pqc-probe` | `openssl` | `official` | Verify OpenSSL version supports `X25519MLKEM768` for PQC checks. |
| `ai-endpoint-probe` | `curl` | `official` | Localhost AI metadata checks. |
| `docker-*` | `docker` | `official` | Offer only if Docker is wanted/present (Podman is often default). |
| `podman-containers` | `podman` | `official` | Offer only if Podman is wanted/present. |
| `nginx-config` | `nginx` | `official` | Offer only if Nginx is present. |
| `apache-config` | `httpd` | `official` | Note: adapter executes `apache2ctl -t`; RHEL/Fedora ships `apachectl`. |
| `mysql-status` | `mariadb` | `official` | Client only; offer when MySQL/MariaDB is detected. |
| `postgres-status` | `postgresql` | `official` | Client only; offer when PostgreSQL is detected. |
| `redis-info` | `redis` | `official` | Client only; offer when Redis is detected. |
| `mongodb-status` | `mongodb-mongosh` | `vendor-repo` | Verify official MongoDB repo for this release. |
| `clickhouse-version` | `clickhouse-client` | `vendor-repo` | Verify official ClickHouse repo for this release. |
| `trivy-rootfs`, `trivy-image` | `trivy` | `vendor-repo` | Aqua Security official RPM repo (see below). |
| `osquery` | `osquery` | `vendor-repo` | Official `pkg.osquery.io` RPM repo (see below). |
| `grype-image` | (release binary) | `release-binary` | Not in standard DNF/EPEL repos; verify Anchore release + checksum. |
| `dockle-image` | (release binary) | `release-binary` | Not in standard DNF/EPEL repos; verify GitHub release + checksum. |
| `kube-bench` | (release `.rpm`) | `release-binary` | Kubernetes nodes only; official Aqua Security `.rpm` release + checksum. |
| `sshamble-local` | (Go / release binary) | `release-binary` | Not in standard DNF/EPEL repos; official `runZeroInc/sshamble`. |

Skip `debsecan`, `debsums`, and `host-packages-dpkg` (`wrong_distro_family`).

## Per-tool installation and configuration

Require separate explicit approval before **every** command below. Back up any
existing configuration file before modifying it.

### EPEL (RHEL / AlmaLinux / Rocky / CentOS only)

Label as `epel` and ask separate approval before enabling:

```bash
sudo dnf install epel-release
```

(On Oracle Linux, the equivalent package varies by version; verify before
running.)

### ClamAV (`clamav`, `clamav-update`)

1. Install:
   ```bash
   sudo dnf install clamav clamav-update
   ```
   (Some Fedora/EPEL builds also split out `clamav-freshclam` — verify package
   contents with `rpm -ql clamav-update` if `freshclam` or the unit is absent.)
2. Check `/etc/freshclam.conf` (back up before editing): comment out or remove
   any active `Example` line, and confirm ownership/permissions allow the
   updater user to read it (for example `root:clamupdate` mode `0640` if the
   `clamupdate` group exists on this release).
3. Download signatures (network) and optionally enable the updater service:
   ```bash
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
existing `/var/lib/aide/aide.db.gz` (or `aide.db`).

1. Install:
   ```bash
   sudo dnf install aide
   ```
2. Review `/etc/aide.conf` (official docs: https://aide.github.io/doc/) and
   confirm the configured `database_in` / `database_out` paths.
3. Only after confirming a clean host and no existing trusted baseline:
   ```bash
   sudo aide --init
   sudo mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
   ```
   (Check the actual filename written under `/var/lib/aide/` in case your
   version emits uncompressed `aide.db.new`.)

### rkhunter (`rkhunter`)

1. Install:
   ```bash
   sudo dnf install rkhunter
   ```
2. Review `/etc/rkhunter.conf` (`UPDATE_MIRRORS=1` if network updates are
   desired; back up before editing).
3. Update signatures (network) and, **only on a known-clean host**, initialize
   file properties:
   ```bash
   sudo rkhunter --update
   sudo rkhunter --propupd
   ```

### Auditd (`audit`)

1. Install (often already installed):
   ```bash
   sudo dnf install audit
   ```
2. Place custom rules under `/etc/audit/rules.d/`, load them, and enable the
   service:
   ```bash
   sudo augenrules --load
   sudo systemctl enable --now auditd
   ```

### Fail2ban (`fail2ban`)

1. Install:
   ```bash
   sudo dnf install fail2ban
   ```
2. Do not edit `/etc/fail2ban/jail.conf`. Create `/etc/fail2ban/jail.local`
   (back up if it exists) after explicit approval. Enable `[sshd]` and verify
   firewall backend matches `firewalld` / `nftables` (and check SELinux notes
   if bans fail to apply):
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

### Trivy (`trivy`, official Aqua Security RPM repo)

Label clearly as `vendor-repo` and ask separate approval before adding the
repository file. Docs:
https://trivy.dev/latest/getting-started/installation/

1. Create `/etc/yum.repos.d/trivy.repo`:
   ```bash
   sudo tee /etc/yum.repos.d/trivy.repo << 'EOF'
   [trivy]
   name=Trivy repository
   baseurl=https://get.trivy.dev/rpm/releases/$basearch/
   gpgcheck=1
   enabled=1
   gpgkey=https://get.trivy.dev/rpm/public.key
   EOF
   ```
2. Install (use `yum` on older RHEL/CentOS):
   ```bash
   sudo dnf install trivy
   ```

### osquery (`osquery`, official `pkg.osquery.io` RPM repo)

Label clearly as `vendor-repo`. Do not use blind shell installers. Consult the
official Linux install guide to verify the current repository definition and
GPG key before proposing commands:
https://osquery.readthedocs.io/en/stable/installation/install-linux/

### Other tools (`lynis`, `chkrootkit`, `wireshark-cli`, `testssl`, `nmap`, `policycoreutils`, `libcap`)

- Install only the selected packages with `sudo dnf install <package>`.
- On Fedora/RHEL, note that `httpd` installs `apachectl`, whereas the
  `apache-config` adapter looks for `apache2ctl`. Do not create symlinks
  silently; report this as a compatibility gap unless the operator chooses
  otherwise.

## Post-setup verification (read-only)

After running approved commands, re-run `system_bootstrap` with
`createProfile=false`. Useful read-only spot checks (only with approval if
run via shell):

- ClamAV signatures: `ls -lh /var/lib/clamav`
- AIDE DB: `ls -lh /var/lib/aide/aide.db*` and `sudo aide --config-check`
- Auditd status: `sudo auditctl -s`
- Fail2ban status: `sudo fail2ban-client status`
- SELinux status: `sestatus`
