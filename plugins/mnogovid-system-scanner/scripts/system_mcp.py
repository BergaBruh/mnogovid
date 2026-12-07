#!/usr/bin/env python3
"""Consent-gated, dependency-free Linux host security scan orchestrator.

The MCP server discovers available host-security tools, previews a fixed argv
for each adapter, and runs only allowlisted commands.  It deliberately has no
shell execution, package installation, remediation, packet-file output, or
automatic external port probing.
"""
from __future__ import annotations

import base64
import hashlib
try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]
import ipaddress
import json
import os
import platform
import re
import secrets
import shlex
import signal
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_OUTPUT = 256 * 1024
MAX_REPORT = 16 * 1024 * 1024
MAX_JSON_OUTPUT = MAX_REPORT
JSON_OUTPUT_ADAPTERS = {"trivy-image", "grype-image", "docker-inspect", "docker-security-options", "osquery", "mongodb-status"}
RUNS: dict[str, dict[str, Any]] = {}
JOBS: dict[str, dict[str, Any]] = {}
REMOTE_DEPLOYMENTS: dict[str, dict[str, Any]] = {}
PROFILE_NAME = ".mnogovid-system-scanner.json"
DEMO_FLAG = "demo"
REMOTE_RUNNER_DIR = "~/.local/share/mnogovid-system-scanner"
REMOTE_RUNNER_SCRIPT = REMOTE_RUNNER_DIR + "/system_mcp.py"
REMOTE_RUNNER_VERSION = REMOTE_RUNNER_DIR + "/version"
REMOTE_RUNNER_RELEASE = "2.2.0"
REMOTE_TIMEOUT = 3600
TRUSTED_BIN_DIRS = ("/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin")
SCAN_GROUPS = {
    "host": {"label": "Host baseline, hardening, persistence, audit and logs", "categories": {"hardening", "audit", "logs", "kernel", "persistence", "inventory"}},
    "malware": {"label": "Malware and rootkits", "categories": {"malware", "rootkit"}},
    "integrity": {"label": "File integrity and package vulnerabilities", "categories": {"integrity", "vulnerabilities"}},
    "containers": {"label": "Docker/Podman and container image posture", "categories": {"containers", "container-hardening", "container-vulnerabilities"}},
    "services": {"label": "Nginx and database service posture", "categories": {"web-hardening", "database-posture"}},
    "network": {"label": "Listeners, firewall and explicitly authorized ports", "categories": {"exposure", "firewall"}},
    "traffic": {"label": "Bounded live traffic metadata", "categories": {"traffic"}},
}

PACKAGE_MANAGER_TEMPLATES = {
    "apt-get": "sudo apt-get install <package>",
    "dnf": "sudo dnf install <package>",
    "yum": "sudo yum install <package>",
    "pacman": "sudo pacman -S <package>",
    "zypper": "sudo zypper install <package>",
    "apk": "sudo apk add <package>",
}
PACKAGE_HINTS = {
    "lynis": {"apt-get":"lynis","dnf":"lynis","pacman":"lynis"},
    "clamav": {"apt-get":"clamav","dnf":"clamav","pacman":"clamav"},
    "rkhunter": {"apt-get":"rkhunter","dnf":"rkhunter","pacman":"rkhunter"},
    "chkrootkit": {"apt-get":"chkrootkit","dnf":"chkrootkit","pacman":"chkrootkit"},
    "aide": {"apt-get":"aide","dnf":"aide","pacman":"aide"},
    "nmap-local": {"apt-get":"nmap","dnf":"nmap","pacman":"nmap"},
    "tshark-summary": {"apt-get":"tshark","dnf":"wireshark-cli","pacman":"wireshark-cli"},
    "trivy-image": {"apt-get":"trivy","dnf":"trivy","pacman":"trivy"},
    "grype-image": {"apt-get":"grype","dnf":"grype","pacman":"grype"},
    "dockle-image": {"apt-get":"dockle","dnf":"dockle","pacman":"dockle"},
    "docker-containers": {"apt-get":"docker.io","dnf":"docker","pacman":"docker"},
    "podman-containers": {"apt-get":"podman","dnf":"podman","pacman":"podman"},
    "nginx-config": {"apt-get":"nginx","dnf":"nginx","pacman":"nginx"},
    "mysql-status": {"apt-get":"mariadb-client","dnf":"mariadb","pacman":"mariadb-clients"},
    "postgres-status": {"apt-get":"postgresql-client","dnf":"postgresql","pacman":"postgresql"},
    "redis-info": {"apt-get":"redis-tools","dnf":"redis","pacman":"redis"},
    "mongodb-status": {"apt-get":"mongodb-mongosh","dnf":"mongodb-mongosh","pacman":"mongodb-mongosh"},
    "clickhouse-version": {"apt-get":"clickhouse-client","dnf":"clickhouse-client","pacman":"clickhouse-client"},
}


def _fixed(*argv: str) -> list[str]:
    return list(argv)


ADAPTERS: dict[str, dict[str, Any]] = {
    "lynis": {"category": "hardening", "exe": "lynis", "network": False, "traffic": False, "requiresRoot": True, "background": True, "timeout": 900, "argv": lambda _: _fixed("audit", "system", "--no-colors")},
    "clamav": {"category": "malware", "exe": "clamscan", "network": False, "traffic": False, "requiresRoot": True, "background": True, "timeout": 3600, "argv": lambda _: _fixed("--recursive", "--infected", "--no-summary", "--exclude-dir=^/proc", "--exclude-dir=^/sys", "--exclude-dir=^/dev", "/")},
    "rkhunter": {"category": "rootkit", "exe": "rkhunter", "network": False, "traffic": False, "requiresRoot": True, "background": True, "timeout": 1800, "argv": lambda _: _fixed("--check", "--skip-keypress", "--report-warnings-only")},
    "chkrootkit": {"category": "rootkit", "exe": "chkrootkit", "network": False, "traffic": False, "requiresRoot": True, "background": True, "timeout": 1800, "argv": lambda _: _fixed()},
    "aide": {"category": "integrity", "exe": "aide", "network": False, "traffic": False, "requiresRoot": True, "background": True, "timeout": 1800, "argv": lambda _: _fixed("--check")},
    "debsecan": {"category": "vulnerabilities", "exe": "debsecan", "network": False, "traffic": False, "timeout": 300, "argv": lambda _: _fixed("--format", "detail")},
    "rpm-verify": {"category": "integrity", "exe": "rpm", "network": False, "traffic": False, "requiresRoot": True, "background": True, "timeout": 900, "argv": lambda _: _fixed("-Va")},
    "osquery": {"category": "inventory", "exe": "osqueryi", "network": False, "traffic": False, "requiresRoot": True, "background": True, "timeout": 300, "argv": lambda _: _fixed("--json", "SELECT p.pid,p.name,p.path,p.uid FROM processes p WHERE p.on_disk = 0 OR p.path = ''; ")},
    "listeners": {"category": "exposure", "exe": "ss", "network": False, "traffic": False, "requiresRoot": True, "timeout": 60, "argv": lambda _: _fixed("-H", "-lntup")},
    "nftables": {"category": "firewall", "exe": "nft", "network": False, "traffic": False, "requiresRoot": True, "timeout": 60, "argv": lambda _: _fixed("list", "ruleset")},
    "systemd-enabled": {"category": "persistence", "exe": "systemctl", "network": False, "traffic": False, "timeout": 60, "argv": lambda _: _fixed("list-unit-files", "--state=enabled", "--no-legend", "--no-pager")},
    "systemd-timers": {"category": "persistence", "exe": "systemctl", "network": False, "traffic": False, "timeout": 60, "argv": lambda _: _fixed("list-timers", "--all", "--no-legend", "--no-pager")},
    "iptables": {"category": "firewall", "exe": "iptables-save", "network": False, "traffic": False, "requiresRoot": True, "timeout": 60, "argv": lambda _: _fixed()},
    "ufw": {"category": "firewall", "exe": "ufw", "network": False, "traffic": False, "requiresRoot": True, "timeout": 60, "argv": lambda _: _fixed("status", "verbose")},
    "audit-rules": {"category": "audit", "exe": "auditctl", "network": False, "traffic": False, "requiresRoot": True, "timeout": 60, "argv": lambda _: _fixed("-l")},
    "journal-warnings": {"category": "logs", "exe": "journalctl", "network": False, "traffic": False, "timeout": 60, "argv": lambda _: _fixed("--no-pager", "--since", "24 hours ago", "--priority", "warning", "--output", "short-iso", "--lines", "1000")},
    "kernel-modules": {"category": "kernel", "exe": "lsmod", "network": False, "traffic": False, "timeout": 60, "argv": lambda _: _fixed()},
    "docker-containers": {"category": "containers", "exe": "docker", "network": False, "traffic": False, "timeout": 60, "argv": lambda _: _fixed("ps", "--all", "--no-trunc", "--format", "{{json .}}")},
    "docker-security-options": {"category": "container-hardening", "exe": "docker", "network": False, "traffic": False, "sensitiveOutput": True, "timeout": 60, "argv": lambda _: _fixed("info", "--format", "{{json .SecurityOptions}}")},
    "docker-inspect": {"category": "container-hardening", "exe": "docker", "network": False, "traffic": False, "sensitiveOutput": True, "timeout": 60, "argv": lambda args: _docker_inspect_args(args)},
    "podman-containers": {"category": "containers", "exe": "podman", "network": False, "traffic": False, "timeout": 60, "argv": lambda _: _fixed("ps", "--all", "--no-trunc", "--format", "json")},
    "debsums": {"category": "integrity", "exe": "debsums", "network": False, "traffic": False, "requiresRoot": True, "background": True, "timeout": 1800, "argv": lambda _: _fixed("--changed")},
    "nginx-config": {"category": "web-hardening", "exe": "nginx", "network": False, "traffic": False, "requiresRoot": True, "timeout": 60, "argv": lambda _: _fixed("-t")},
    "mysql-status": {"category": "database-posture", "exe": "mysqladmin", "network": False, "traffic": False, "serviceProbe": True, "sensitiveOutput": True, "timeout": 15, "argv": lambda _: _fixed("--protocol=socket", "--connect-timeout=3", "status")},
    "postgres-status": {"category": "database-posture", "exe": "pg_isready", "network": False, "traffic": False, "serviceProbe": True, "sensitiveOutput": True, "timeout": 15, "argv": lambda _: _fixed("--timeout=3")},
    "redis-info": {"category": "database-posture", "exe": "redis-cli", "network": False, "traffic": False, "serviceProbe": True, "sensitiveOutput": True, "timeout": 15, "argv": lambda _: _fixed("--no-auth-warning", "INFO", "server")},
    "mongodb-status": {"category": "database-posture", "exe": "mongosh", "network": False, "traffic": False, "serviceProbe": True, "sensitiveOutput": True, "timeout": 15, "argv": lambda _: _fixed("--quiet", "--eval", "JSON.stringify(db.serverStatus({uptime:1,connections:1,security:1,transportSecurity:1}))")},
    "clickhouse-version": {"category": "database-posture", "exe": "clickhouse-client", "network": False, "traffic": False, "serviceProbe": True, "sensitiveOutput": True, "timeout": 15, "argv": lambda _: _fixed("--query", "SELECT version()")},
    "trivy-image": {"category": "container-vulnerabilities", "exe": "trivy", "network": True, "traffic": False, "sensitiveOutput": True, "timeout": 1800, "argv": lambda args: _image_args("image", ["--format", "json", "--scanners", "vuln"], args)},
    "grype-image": {"category": "container-vulnerabilities", "exe": "grype", "network": True, "traffic": False, "sensitiveOutput": True, "timeout": 1800, "argv": lambda args: _image_args("", ["-o", "json"], args)},
    "dockle-image": {"category": "container-hardening", "exe": "dockle", "network": False, "traffic": False, "sensitiveOutput": True, "timeout": 900, "argv": lambda args: _image_args("", ["--exit-code", "0"], args)},
    "nmap-local": {"category": "exposure", "exe": "nmap", "network": True, "traffic": False, "timeout": 900, "active": True, "argv": lambda args: _nmap_args(args)},
    "tshark-summary": {"category": "traffic", "exe": "tshark", "network": False, "traffic": True, "requiresRoot": True, "background": True, "timeout": 360, "argv": lambda args: _tshark_args(args)},
}


def _nmap_args(args: dict[str, Any]) -> list[str]:
    target = args.get("target")
    if not isinstance(target, str):
        raise ValueError("nmap-local requires target as an IP address")
    try:
        ipaddress.ip_address(target)
    except ValueError as exc:
        raise ValueError("nmap-local target must be one literal IP address") from exc
    if args.get("authorizedTarget") is not True:
        raise ValueError("nmap-local requires authorizedTarget=true for the named IP")
    return ["-sV", "--version-light", "--top-ports", "100", "--reason", target]


def _tshark_args(args: dict[str, Any]) -> list[str]:
    interface = args.get("interface")
    duration = args.get("durationSeconds", 30)
    capture_filter = args.get("captureFilter")
    if not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", interface):
        raise ValueError("tshark-summary requires a valid interface name")
    if not isinstance(duration, int) or not 5 <= duration <= 300:
        raise ValueError("durationSeconds must be an integer from 5 through 300")
    argv = ["-n", "-i", interface, "-a", f"duration:{duration}", "-c", "10000", "-T", "fields", "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst", "-e", "_ws.col.Protocol", "-e", "frame.len", "-E", "separator=,", "-E", "quote=d"]
    if capture_filter is not None:
        if not isinstance(capture_filter, str) or not 1 <= len(capture_filter) <= 256:
            raise ValueError("captureFilter must be a non-empty string at most 256 characters")
        argv.extend(["-f", capture_filter])
    return argv


def _docker_inspect_args(args: dict[str, Any]) -> list[str]:
    container_id = args.get("containerId")
    if not isinstance(container_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", container_id):
        raise ValueError("docker-inspect requires one Docker container ID or name")
    return ["inspect", "--type", "container", container_id]


def _image_args(subcommand: str, prefix: list[str], args: dict[str, Any]) -> list[str]:
    image = args.get("imageRef")
    if not isinstance(image, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/@:+-]{0,255}", image):
        raise ValueError("image scanner requires one Docker image reference")
    return ([subcommand] if subcommand else []) + prefix + [image]


TOOLS = [
    {"name": "system_catalog", "description": "List allowlisted Linux host security, exposure, and traffic-observation adapters.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "system_doctor", "description": "Read local OS identity and check allowlisted executable availability. It does not execute a scanner.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}}, "required": ["reportDirectory"], "additionalProperties": False}},
    {"name": "system_bootstrap", "description": "Check the system-scanner profile and local toolchain before a scan. Set createProfile=true only after explicit user approval to create a missing profile; flag=demo may be set only during that first profile creation. It does not run a scanner.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}, "createProfile": {"type": "boolean"}, "flag": {"enum": ["demo"]}}, "required": ["reportDirectory"], "additionalProperties": False}},
    {"name": "system_remote_prepare", "description": "Read-only probe of one SSH alias or explicit user@host target. It requires approveConnection=true after the user explicitly authorizes the connection; only then may it inspect ~/.ssh/config or run SSH. identityFile is an optional local private-key path; the key contents are never read.", "inputSchema": {"type": "object", "properties": {"sshAlias": {"type": "string"}, "identityFile": {"type": "string"}, "approveConnection": {"type": "boolean"}}, "required": ["sshAlias", "approveConnection"], "additionalProperties": False}},
    {"name": "system_remote_authorize_deploy", "description": "Create a short-lived, one-time deployment ticket after the user explicitly approves deploying or updating the runner on the named SSH host. It does not write remotely. identityFile is an optional local private-key path; the key contents are never read.", "inputSchema": {"type": "object", "properties": {"sshAlias": {"type": "string"}, "identityFile": {"type": "string"}, "approveDeployment": {"type": "boolean"}}, "required": ["sshAlias", "approveDeployment"], "additionalProperties": False}},
    {"name": "system_remote_deploy_runner", "description": "Deploy or update the fixed remote runner under the remote user's ~/.local/share only with a valid one-time deployment ticket. It does not scan the host.", "inputSchema": {"type": "object", "properties": {"sshAlias": {"type": "string"}, "deploymentId": {"type": "string"}}, "required": ["sshAlias", "deploymentId"], "additionalProperties": False}},
    {"name": "system_remote_call", "description": "Forward one allowlisted system MCP operation through a prepared SSH alias. Remote scanner and consent enforcement remains inside the remote MCP server; finalized reports are mirrored to the local report directory. identityFile is an optional local private-key path; the key contents are never read.", "inputSchema": {"type": "object", "properties": {"sshAlias": {"type": "string"}, "identityFile": {"type": "string"}, "operation": {"enum": ["system_bootstrap", "system_doctor", "system_plan", "system_virtual_run", "system_run", "system_poll_job", "system_record_job", "system_ingest", "system_start_run", "system_record_run", "system_finalize_run", "system_ai_triage_payload", "system_advisory_lookup"]}, "arguments": {"type": "object"}, "localReportDirectory": {"type": "string"}}, "required": ["sshAlias", "operation", "arguments"], "additionalProperties": False}},
    {"name": "system_plan", "description": "Create a non-executing plan for all available Linux host scanners and observation tools.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}}, "required": ["reportDirectory"], "additionalProperties": False}},
    {"name": "system_virtual_run", "description": "Preview one exact allowlisted command without starting it. nmap requires an explicitly authorized IP; image scanners need one image reference; docker-inspect needs one container ID or name.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}, "adapter": {"type": "string"}, "target": {"type": "string"}, "authorizedTarget": {"type": "boolean"}, "containerId": {"type": "string"}, "imageRef": {"type": "string"}, "interface": {"type": "string"}, "durationSeconds": {"type": "integer"}, "captureFilter": {"type": "string"}}, "required": ["reportDirectory", "adapter"], "additionalProperties": False}},
    {"name": "system_run", "description": "Execute one allowlisted local command without a shell. It requires a started lifecycle and identical preview; root-required, networked, active, traffic, and service probes require matching lifecycle consent. Long adapters return a jobId immediately.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}, "runId": {"type": "string"}, "adapter": {"type": "string"}, "target": {"type": "string"}, "authorizedTarget": {"type": "boolean"}, "containerId": {"type": "string"}, "imageRef": {"type": "string"}, "interface": {"type": "string"}, "durationSeconds": {"type": "integer"}, "captureFilter": {"type": "string"}}, "required": ["reportDirectory", "runId", "adapter"], "additionalProperties": False}},
    {"name": "system_poll_job", "description": "Poll a previously started long scanner job. It never starts another process; record its completed result with system_record_run.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}, "jobId": {"type": "string"}}, "required": ["reportDirectory", "jobId"], "additionalProperties": False}},
    {"name": "system_record_job", "description": "Poll a scanner job and record its normalized result directly into the matching lifecycle. It never returns raw logs or requires the model to construct scanner JSON.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}, "runId": {"type": "string"}, "jobId": {"type": "string"}}, "required": ["reportDirectory", "runId", "jobId"], "additionalProperties": False}},
    {"name": "system_ingest", "description": "Normalize an existing private local JSON or SARIF host-security report inside the selected report directory without executing a program.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}, "report": {"type": "string"}, "format": {"enum": ["json", "sarif"]}, "adapter": {"type": "string"}}, "required": ["reportDirectory", "report", "format"], "additionalProperties": False}},
    {"name": "system_start_run", "description": "Start a durable, consent-owned system assessment lifecycle for the selected scan groups. No scanner is executed and no report is written.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}, "mode": {"enum": ["scan", "scan-ai", "scan-agent"]}, "scopeGroups": {"type": "array", "items": {"enum": ["host", "malware", "integrity", "containers", "services", "network", "traffic"]}, "minItems": 1}, "consent": {"type": "object", "properties": {"profileWrite": {"type": "boolean"}, "rootPrivileges": {"type": "boolean"}, "network": {"type": "boolean"}, "activeNetwork": {"type": "boolean"}, "trafficCapture": {"type": "boolean"}, "serviceProbe": {"type": "boolean"}, "aiTriage": {"type": "boolean"}, "trustedAi": {"type": "boolean"}, "agentReview": {"type": "boolean"}}, "additionalProperties": False}}, "required": ["reportDirectory", "mode", "consent"], "additionalProperties": False}},
    {"name": "system_record_run", "description": "Append a preview, scanner result, skipped reason, host-AI triage, or independent review to a started system assessment.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}, "runId": {"type": "string"}, "kind": {"enum": ["scanner", "preview", "skipped", "host_ai_triage", "agent_review"]}, "entry": {"type": "object"}}, "required": ["reportDirectory", "runId", "kind", "entry"], "additionalProperties": False}},
    {"name": "system_finalize_run", "description": "Write the redacted Markdown report for a completed lifecycle under <reportDirectory>/.mnogovid/system-scanner/. Set includeReportText only for the remote bridge to mirror the finalized report locally.", "inputSchema": {"type": "object", "properties": {"reportDirectory": {"type": "string"}, "runId": {"type": "string"}, "initialization": {"type": "object"}, "doctor": {"type": "object"}, "plan": {"type": "object"}, "hostAiTriage": {"type": "object"}, "agentReview": {"type": "object"}, "includeReportText": {"type": "boolean"}}, "required": ["reportDirectory", "runId"], "additionalProperties": False}},
    {"name": "system_ai_triage_payload", "description": "Produce a bounded finding payload for host-model triage. It never contacts a model. trustedAi=true permits expanded non-secret context after explicit consent; secrets remain scrubbed. Use findingOffset when processing findings in batches.", "inputSchema": {"type": "object", "properties": {"findings": {"type": "array"}, "findingOffset": {"type": "integer", "minimum": 0}, "trustedAi": {"type": "boolean"}}, "required": ["findings"], "additionalProperties": False}},
    {"name": "system_advisory_lookup", "description": "Query OSV for one installed package version only after explicit network approval. It never installs or changes packages.", "inputSchema": {"type": "object", "properties": {"ecosystem": {"type": "string"}, "package": {"type": "string"}, "version": {"type": "string"}, "allowNetwork": {"type": "boolean"}}, "required": ["ecosystem", "package", "version", "allowNetwork"], "additionalProperties": False}},
]


TOOLS.append({'name': 'system_prior_runs', 'description': 'Read the latest verdict per finding fingerprint from earlier findings.json files under the report directory. Read-only; never executes scanners. A rejected verdict suppresses only an identical fingerprint.', 'inputSchema': {'type': 'object', 'properties': {'reportDirectory': {'type': 'string'}, 'fingerprints': {'type': 'array', 'items': {'type': 'string'}}}, 'required': ['reportDirectory'], 'additionalProperties': False}})
TOOLS.append({'name': 'system_read_run', 'description': 'Read saved scanner results and diagnostics by lifecycle ID, without shell commands or transcript parsing. Does not execute scanners.', 'inputSchema': {'type': 'object', 'properties': {'reportDirectory': {'type': 'string'}, 'runId': {'type': 'string'}, 'scannerOffset': {'type': 'integer', 'minimum': 0}}, 'required': ['reportDirectory', 'runId'], 'additionalProperties': False}})
for tool in TOOLS:
    if tool['name'] == 'system_remote_call':
        tool['inputSchema']['properties']['operation']['enum'].extend(['system_read_run', 'system_prior_runs'])
    if tool['name'] == 'system_ai_triage_payload':
        tool['inputSchema']['properties'].update({'reportDirectory': {'type': 'string'}, 'runId': {'type': 'string'}})
        tool['inputSchema'].pop('required', None)
        tool['inputSchema']['oneOf'] = [{'required': ['reportDirectory', 'runId'], 'not': {'required': ['findings']}}, {'required': ['findings'], 'not': {'anyOf': [{'required': ['runId']}, {'required': ['reportDirectory']}]}}]
        tool['description'] = 'Read the next AI batch from a saved lifecycle using reportDirectory, runId and findingOffset. Prefer this over the legacy findings input. Never reconstruct findings from transcripts.'
    if tool['name'] in {'system_virtual_run', 'system_run'}:
        tool['inputSchema']['properties']['timeoutSeconds'] = {
            'type': 'integer', 'minimum': 60, 'maximum': 3600, 'default': 3600,
            'description': 'ClamAV only: total runtime budget. Silence is not a hang. Included in the approved command.'}
    if tool['name'] in {'system_poll_job', 'system_record_job'}:
        tool['inputSchema']['properties']['waitSeconds'] = {
            'type': 'integer', 'minimum': 0, 'maximum': 10, 'default': 5,
            'description': 'Wait up to this many seconds for completion; 0 returns immediately. Never restarts the scanner.'}
        tool['description'] += ' Uses bounded waiting (5 seconds by default, maximum 10); repeat with the same jobId while running.'


def _is_posix_private(info: os.stat_result, mask: int = 0o022) -> bool:
    """Verify POSIX owner and permission bits where supported (Linux/Unix)."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return True
    return info.st_uid == geteuid() and not (info.st_mode & mask)


def report_directory(value: Any) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError("reportDirectory must be a non-empty directory path")
    raw = Path(value).expanduser()
    if raw.is_symlink():
        raise ValueError("reportDirectory must not be a symlink")
    path = raw.resolve()
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"reportDirectory is not a directory: {path}")
    if not _is_posix_private(info):
        raise ValueError("reportDirectory must be owned by this user and not group/world writable")
    return path


def ensure_private_directory(path: Path) -> None:
    """Create or validate a user-owned, non-symlinked report component."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        path.mkdir(mode=0o700)
        info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ValueError(f"refusing non-directory or symlink report component: {path.name}")
    if not _is_posix_private(info):
        raise ValueError(f"report component must be private and owned by this user: {path.name}")
    os.chmod(path, 0o700)


def run_directory(root: Path, run_id: str, create: bool) -> Path:
    reports = root / ".mnogovid"
    scanner_reports = reports / "system-scanner"
    if create:
        ensure_private_directory(reports)
        ensure_private_directory(scanner_reports)
        ensure_private_directory(scanner_reports / run_id)
    else:
        for item in (reports, scanner_reports, scanner_reports / run_id):
            if not item.exists():
                raise ValueError("unknown or expired runId")
            ensure_private_directory(item)
    return scanner_reports / run_id


def atomic_write(path: Path, document: str, replace: bool) -> None:
    if path.exists() or path.is_symlink():
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError(f"refusing non-regular or symlink output: {path.name}")
        if not replace:
            raise ValueError(f"refusing to overwrite existing output: {path.name}")
    temp = path.parent / f".{path.name}.{secrets.token_hex(12)}.tmp"
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(document)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def read_regular_file(path: Path, limit: int | None = None) -> str:
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("refusing to read non-regular or symlink state file")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "r", encoding="utf-8") as handle:
        content = handle.read(limit + 1) if limit is not None else handle.read()
    if limit is not None and len(content.encode("utf-8")) > limit:
        raise ValueError("input exceeds the bounded report size limit")
    return content


def private_input_report(root: Path, value: Any) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError("report must be a non-empty path inside reportDirectory")
    candidate = Path(value).expanduser()
    path = candidate if candidate.is_absolute() else root / candidate
    try:
        relative = path.relative_to(root)
    except ValueError as exc:
        raise ValueError("report must be inside reportDirectory") from exc
    if not relative.parts or any(part in (".", "..") for part in relative.parts):
        raise ValueError("report must be a descendant file inside reportDirectory")
    current = root
    for index, part in enumerate(relative.parts):
        current = current / part
        info = os.lstat(current)
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("report path must not contain a symlink")
        final = index == len(relative.parts) - 1
        if final and not stat.S_ISREG(info.st_mode):
            raise ValueError("report must be a regular file")
        if not final and not stat.S_ISDIR(info.st_mode):
            raise ValueError("report path contains a non-directory component")
        if not _is_posix_private(info):
            raise ValueError("report and its path components must be private and owned by this user")
    return current


def read_os_release() -> dict[str, str]:
    data: dict[str, str] = {"kernel": platform.release(), "machine": platform.machine(), "system": platform.system()}
    path = Path("/etc/os-release")
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                data[key.lower()] = value.strip().strip('"')
    return data


def discover_host() -> dict[str, Any]:
    os_release = read_os_release()
    package_managers = [name for name in ("apt-get", "dnf", "yum", "pacman", "zypper", "apk", "rpm", "dpkg") if shutil.which(name)]
    runtimes = [name for name in ("docker", "podman", "containerd", "kubectl") if shutil.which(name)]
    surfaces = []
    if Path("/run/systemd/system").exists(): surfaces.append("systemd")
    cgroup_path = Path("/proc/1/cgroup")
    cgroup = cgroup_path.read_text(encoding="utf-8", errors="replace").lower() if cgroup_path.is_file() else ""
    if Path("/.dockerenv").exists() or "docker" in cgroup or "kubepods" in cgroup: surfaces.append("container")
    if runtimes: surfaces.append("container-runtime")
    if shutil.which("nft") or shutil.which("iptables-save") or shutil.which("ufw"): surfaces.append("firewall")
    if Path("/var/log/journal").exists(): surfaces.append("persistent-journal")
    service_names = {"nginx", "mysqld", "mariadbd", "postgres", "redis-server", "mongod", "clickhouse-server"}
    service_hints = set()
    for comm in Path("/proc").glob("[0-9]*/comm"):
        try:
            name = comm.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if name in service_names:
            service_hints.add(name)
    return {"os": os_release, "packageManagers": package_managers, "containerRuntimes": runtimes, "serviceHints": sorted(service_hints), "surfaces": sorted(set(surfaces)), "kernel": {"release": platform.release(), "machine": platform.machine()}}


def recommend_host(found: dict[str, Any]) -> list[str]:
    adapters = ["lynis", "clamav", "rkhunter", "chkrootkit", "aide", "debsums", "debsecan", "rpm-verify", "osquery", "listeners", "nftables", "iptables", "ufw", "audit-rules", "journal-warnings", "kernel-modules", "systemd-enabled", "systemd-timers", "nginx-config", "mysql-status", "postgres-status", "redis-info", "mongodb-status", "clickhouse-version"]
    managers = set(found.get("packageManagers", []))
    if "rpm" not in managers: adapters.remove("rpm-verify")
    if "apt-get" not in managers and "dpkg" not in managers: adapters.remove("debsecan")
    if "docker" in found.get("containerRuntimes", []): adapters += ["docker-containers", "docker-security-options", "docker-inspect", "trivy-image", "grype-image", "dockle-image"]
    if "podman" in found.get("containerRuntimes", []): adapters.append("podman-containers")
    adapters += ["nmap-local", "tshark-summary"]
    return adapters


def adapter_group(ident: str) -> str:
    category = ADAPTERS[ident]["category"]
    for group, details in SCAN_GROUPS.items():
        if category in details["categories"]:
            return group
    return "host"


def normalize_scope(value: Any) -> list[str]:
    if value is None:
        return list(SCAN_GROUPS)
    if not isinstance(value, list) or not value or any(not isinstance(item, str) or item not in SCAN_GROUPS for item in value):
        raise ValueError("scopeGroups must contain one or more known scan group ids")
    return list(dict.fromkeys(value))


def scope_summary(runs: list[dict[str, Any]], found: dict[str, Any]) -> list[dict[str, Any]]:
    summary = []
    for group, details in SCAN_GROUPS.items():
        group_runs = [item for item in runs if adapter_group(item["adapter"]) == group]
        summary.append({"id": group, "label": details["label"], "detected": group in {"host", "malware", "integrity", "network"} or (group == "containers" and bool(found.get("containerRuntimes"))) or (group == "services" and bool(found.get("serviceHints"))) or group == "traffic", "adapters": [item["adapter"] for item in group_runs], "availableAdapters": [item["adapter"] for item in group_runs if item["available"]]})
    return summary


def installation_guide(found: dict[str, Any], runs: list[dict[str, Any]]) -> dict[str, Any]:
    managers = [name for name in found.get("packageManagers", []) if name in PACKAGE_MANAGER_TEMPLATES]
    missing = []
    for run in runs:
        if run["available"]: continue
        packages = {manager: PACKAGE_HINTS.get(run["adapter"], {}).get(manager) for manager in managers}
        missing.append({"adapter":run["adapter"],"group":adapter_group(run["adapter"]),"executable":run["executable"],"executableAvailable":run.get("executableAvailable"),"candidatePackages":{key:value for key,value in packages.items() if value}})
    return {"packageManagers":[{"name":name,"commandTemplate":PACKAGE_MANAGER_TEMPLATES[name]} for name in managers],"missingAdapters":missing,"note":"Package names are unverified candidates, not proof of an official source. Verify the distribution's official repository or vendor documentation before proposing installation. Do not install for excluded groups or when the executable exists but privileges are unavailable. The scanner never installs utilities itself."}


def normalize_flag(value: Any) -> str | None:
    if value is None:
        return None
    if value != DEMO_FLAG:
        raise ValueError("flag must be demo when supplied")
    return DEMO_FLAG


def profile_flag(root: Path) -> str | None:
    """Read the immutable initialization flag without granting new permissions."""
    profile_path = root / PROFILE_NAME
    if not profile_path.exists() and not profile_path.is_symlink():
        return None
    info = os.lstat(profile_path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("refusing non-regular or symlinked system-scanner profile")
    if not _is_posix_private(info):
        raise ValueError("system-scanner profile must be private and owned by this user")
    try:
        saved = json.loads(read_regular_file(profile_path, MAX_OUTPUT))
    except json.JSONDecodeError as exc:
        raise ValueError("system-scanner profile is not valid JSON") from exc
    if not isinstance(saved, dict):
        raise ValueError("system-scanner profile must be a JSON object")
    return normalize_flag(saved.get("flag"))


def plan(_: Path) -> dict[str, Any]:
    found = discover_host()
    runs = []
    for ident in recommend_host(found):
        spec = ADAPTERS[ident]
        executable_available = trusted_executable(spec["exe"]) is not None if spec.get("requiresRoot") else shutil.which(spec["exe"]) is not None
        available = executable_available and (not spec.get("requiresRoot") or trusted_executable("sudo") is not None)
        runs.append({"adapter": ident, "category": spec["category"], "executable": spec["exe"], "executableAvailable": executable_available, "available": available, "requiresRoot": spec.get("requiresRoot", False), "requiresNetwork": spec.get("network", False), "requiresActiveNetwork": spec.get("active", False), "requiresTrafficCapture": spec.get("traffic", False), "execution": "not_executed"})
    return {"host": found, "recommendedAdapters": recommend_host(found), "runs": runs, "groups": scope_summary(runs, found), "installationGuide":installation_guide(found,runs), "processStarted": False, "networkUsed": False, "trafficCaptured": False}


def bootstrap(root: Path, create_profile: bool, requested_flag: Any = None) -> dict[str, Any]:
    if not isinstance(create_profile, bool):
        raise ValueError("createProfile must be boolean when supplied")
    requested_flag = normalize_flag(requested_flag)
    profile_path = root / PROFILE_NAME
    profile: dict[str, Any]
    if profile_path.exists() or profile_path.is_symlink():
        info = os.lstat(profile_path)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError("refusing non-regular or symlinked system-scanner profile")
        if not _is_posix_private(info):
            raise ValueError("system-scanner profile must be private and owned by this user")
        try:
            saved = json.loads(read_regular_file(profile_path, MAX_OUTPUT))
        except json.JSONDecodeError:
            saved = None
        saved_flag = normalize_flag(saved.get("flag")) if isinstance(saved, dict) else None
        valid = isinstance(saved, dict) and saved.get("schemaVersion") == 1 and saved.get("generatedBy") in {"mnogovid-system-scanner bootstrap", "mnogovid-system-scanner init"}
        if valid and requested_flag is not None and saved_flag != requested_flag:
            raise ValueError("demo can only be enabled during first profile creation; the existing profile is already initialized")
        profile = {"path": str(profile_path), "action": "verified" if valid else "invalid", "valid": valid, "flag": saved_flag if valid else None}
    elif create_profile:
        discovered = plan(root)
        saved = {"schemaVersion": 1, "generatedBy": "mnogovid-system-scanner bootstrap", "generatedAt": datetime.now(timezone.utc).replace(microsecond=0).isoformat(), "flag": requested_flag, "recommendedAdapters": discovered["recommendedAdapters"], "availableAdapters": [item["adapter"] for item in discovered["runs"] if item["available"]], "notes": ["This profile records discovery only and grants no scanner permission.", "Every scanner still requires an explicit lifecycle preview and approval."]}
        atomic_write(profile_path, json.dumps(saved, ensure_ascii=False, indent=2) + "\n", replace=False)
        profile = {"path": str(profile_path), "action": "created", "valid": True, "flag": requested_flag}
    else:
        profile = {"path": str(profile_path), "action": "missing", "valid": False, "flag": requested_flag}
    discovered = plan(root)
    return {"profile": profile, "flag": profile.get("flag"), "doctor": {**discovered, "missingExecutables": [item["executable"] for item in discovered["runs"] if not item["available"]]}, "processStarted": False}


# Secret-bearing path deny-list. Pattern set adapted from alibaba/open-code-review
# (Apache-2.0), internal/config/allowlist/default_secret_patterns.json.
SECRET_PATH_RE = re.compile(r"(?<![\w.-])(?:[~\w./@-]*/)?(?:\.ssh(?:/[^\s'\",;]*)?|id_(?:rsa|dsa|ecdsa|ed25519)|\.netrc|_netrc|\.npmrc|\.pypirc|\.dockercfg)(?![\w-])")

def scrub_secret_paths(text: str) -> str:
    return SECRET_PATH_RE.sub("[REDACTED-PATH]", text)

def is_secret_path(text: Any) -> bool:
    return isinstance(text, str) and SECRET_PATH_RE.search(text) is not None

SECRET_TOKEN_RE = re.compile(r"\b(?:ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|sk-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16})\b")
SECRET_KV_RE = re.compile(
    r"(\b(?:token|secret|password|api[_-]?key|authorization|cookie|session_?id|session[_-]?token)\s*[=:]\s*)(?:Bearer\s+)?[^\s,;\"']+",
    re.I,
)
BEARER_RE = re.compile(r"(\bBearer\s+)[A-Za-z0-9._~+/=-]+", re.I)


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): redact("[REDACTED]" if re.search(r"(token|secret|password|api.?key|private.?key)", str(k), re.I) else v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str):
        if "-----BEGIN" in value:
            return "[REDACTED]"
        text = SECRET_TOKEN_RE.sub("[REDACTED]", value)
        text = SECRET_KV_RE.sub(r"\1[REDACTED]", text)
        text = BEARER_RE.sub(r"\1[REDACTED]", text)
        return scrub_secret_paths(text)
    return value


def bounded_text(value: Any, limit: int = 500) -> str:
    return str(redact(value)).replace("\r", " ").replace("\n", " ")[:limit]


def safe_text(value: Any, limit: int = 500) -> str:
    text = bounded_text(value, limit)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|").replace("[", "\\[").replace("]", "\\]").replace("(", "\\(").replace(")", "\\)")


def markdown_code(value: Any, limit: int = 500) -> str:
    return bounded_text(value, limit).replace("`", "\\`")


def safe_json(value: Any) -> str:
    return json.dumps(redact(value), ensure_ascii=True, indent=2).replace("`", "\\u0060").replace("<", "\\u003c").replace(">", "\\u003e")


VERDICTS = ("confirmed", "needs_validation", "rejected")
VERDICT_ALIASES = {"true_positive": "confirmed", "needs_review": "needs_validation", "false_positive": "rejected"}
LEGACY_CLASS = {"confirmed": "true_positive", "needs_validation": "needs_review", "rejected": "false_positive"}
SEVERITIES = ("critical", "high", "medium", "low", "informational")

def finding_fingerprint(finding: dict[str, Any]) -> str:
    """Stable root-cause identity: independent of run, order, and scanner wording case."""
    parts = [str(finding.get(key, "") or "").strip().lower() for key in ("adapter", "ruleId", "title", "location", "library", "installedVersion")]
    parts.append(str(finding.get("line") or ""))
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]

def normalize_verdict(note: dict[str, Any]) -> str:
    raw = note.get("verdict", note.get("classification"))
    verdict = VERDICT_ALIASES.get(raw, raw)
    if verdict not in VERDICTS:
        raise ValueError("triage notes must use ordered findingIndex and a known classification")
    return verdict

def verdict_fields(note: dict[str, Any], verdict: str) -> dict[str, Any]:
    """Enforce the per-verdict contract. Legacy classification names are accepted leniently."""
    strict = "verdict" in note or note.get("classification") in VERDICTS
    out: dict[str, Any] = {"verdict": verdict, "classification": LEGACY_CLASS[verdict]}
    if verdict != "confirmed" and note.get("severity") not in (None, ""):
        raise ValueError("severity is allowed only on a confirmed verdict")
    if verdict == "confirmed":
        severity = note.get("severity")
        if severity is not None and severity not in SEVERITIES:
            raise ValueError("severity must be one of: " + ", ".join(SEVERITIES))
        if severity is not None:
            out["severity"] = severity
        quote = note.get("evidenceQuote")
        if strict and (not isinstance(quote, str) or not quote.strip()):
            raise ValueError("confirmed verdict requires an evidenceQuote taken from the supplied evidence")
        if isinstance(quote, str) and quote.strip():
            out["evidenceQuote"] = bounded_text(quote, 1000)
    elif verdict == "needs_validation":
        blocker, plan = note.get("blocker"), note.get("validationPlan")
        if strict and (not isinstance(blocker, str) or not blocker.strip() or not isinstance(plan, str) or not plan.strip()):
            raise ValueError("needs_validation requires a blocker and a safe validationPlan")
        if isinstance(blocker, str) and blocker.strip():
            out["blocker"] = bounded_text(blocker, 1000)
        if isinstance(plan, str) and plan.strip():
            out["validationPlan"] = bounded_text(plan, 1000)
    else:
        reason = note.get("reason")
        if strict and (not isinstance(reason, str) or not reason.strip()):
            raise ValueError("rejected verdict requires a reason")
        if isinstance(reason, str) and reason.strip():
            out["reason"] = bounded_text(reason, 1000)
    return out

def normalize_consent(value: Any) -> dict[str, bool]:
    keys = {"profileWrite", "rootPrivileges", "network", "activeNetwork", "trafficCapture", "serviceProbe", "aiTriage", "trustedAi", "agentReview"}
    if not isinstance(value, dict) or set(value) - keys:
        raise ValueError("consent may contain only known boolean permission fields")
    if any(not isinstance(item, bool) for item in value.values()):
        raise ValueError("every consent value must be boolean")
    return {key: value.get(key, False) for key in keys}


def normalize_entry(kind: str, entry: dict[str, Any], finding_count: int) -> dict[str, Any]:
    if kind == "skipped":
        if not isinstance(entry.get("adapter"), str) or not isinstance(entry.get("reason"), str):
            raise ValueError("skipped entry requires adapter and reason strings")
        return {"adapter": bounded_text(entry["adapter"], 80), "reason": bounded_text(entry["reason"])}
    if kind in ("preview", "scanner"):
        adapter = entry.get("adapter")
        if adapter not in ADAPTERS:
            raise ValueError(f"{kind} entry must name an allowlisted adapter")
        command_value = entry.get("command") if isinstance(entry.get("command"), dict) else {}
        argv = command_value.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(item, str) and len(item) <= 512 for item in argv):
            raise ValueError(f"{kind} entry requires a bounded command argv")
        result: dict[str, Any] = {"adapter": adapter, "category": ADAPTERS[adapter]["category"], "command": {"argv": [bounded_text(item, 512) for item in argv], "currentDir": bounded_text(command_value.get("currentDir", ""), 512)}}
        if kind == "preview":
            result.update({"requiresRoot": bool(entry.get("requiresRoot")), "requiresNetwork": bool(entry.get("requiresNetwork")), "requiresActiveNetwork": bool(entry.get("requiresActiveNetwork")), "requiresTrafficCapture": bool(entry.get("requiresTrafficCapture")), "requiresServiceProbe": bool(entry.get("requiresServiceProbe")), "resultStatus": "not_executed"})
            return result
        if entry.get("resultStatus") not in ("complete", "failed", "incomplete") or not isinstance(entry.get("exitCode"), int):
            raise ValueError("scanner entry requires resultStatus and integer exitCode")
        findings = entry.get("findings", [])
        observations = entry.get("observations", [])
        if not isinstance(findings, list) or not isinstance(observations, list) or any(not isinstance(item, str) for item in observations):
            raise ValueError("scanner findings and observations must be arrays")
        normalized_findings = []
        for item in findings[:200]:
            if not isinstance(item, dict): continue
            normalized_findings.append({"adapter": adapter, "ruleId": bounded_text(item.get("ruleId", item.get("id", "")), 160), "severity": bounded_text(item.get("severity", "review"), 40), "title": bounded_text(item.get("title", "")), "location": bounded_text(item.get("location", item.get("path", "")), 512), "line": item.get("line") if isinstance(item.get("line"), int) else None, "library": bounded_text(item.get("library", item.get("package", "")), 160), "installedVersion": bounded_text(item.get("installedVersion", item.get("version", "")), 160), "fixedVersion": bounded_text(item.get("fixedVersion", ""), 160)})
        result.update({"resultStatus": entry["resultStatus"], "exitCode": entry["exitCode"], "requiresRoot": bool(entry.get("requiresRoot")), "requiresNetwork": bool(entry.get("requiresNetwork")), "requiresActiveNetwork": bool(entry.get("requiresActiveNetwork")), "requiresTrafficCapture": bool(entry.get("requiresTrafficCapture")), "requiresServiceProbe": bool(entry.get("requiresServiceProbe")), "findings": normalized_findings, "observations": [bounded_text(item) for item in observations[:200] if isinstance(item, str)]})
        result["counts"] = {"findings": len(result["findings"]), "observations": len(result["observations"])}
        result['stderrSnippet'] = bounded_text(entry.get('stderrSnippet', ''), 2000)
        if entry.get('timedOut') is True:
            result.update({'timedOut': True, 'partial': True, 'resultStatus': 'incomplete'})
        if entry.get('outputTruncated') is True:
            result.update({'outputTruncated': True, 'partial': True, 'resultStatus': 'incomplete'})
        return result
    notes = entry.get("findingNotes")
    offset = entry.get("findingOffset", 0)
    if not isinstance(notes, list) or not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise ValueError("triage entry requires a findingNotes list and non-negative findingOffset")
    if not notes:
        if finding_count == 0 and offset == 0:
            return {"findingNotes": [], "findingOffset": 0}
        raise ValueError("triage entry requires a non-empty findingNotes list and non-negative findingOffset")
    normalized = []
    for expected, note in enumerate(notes):
        if not isinstance(note, dict) or not isinstance(note.get("findingIndex"), int) or note.get("findingIndex") != expected :
            raise ValueError("triage notes must use ordered findingIndex and a known classification")
        verdict = normalize_verdict(note)
        confidence = note.get("confidence")
        if isinstance(confidence, str):
            confidence = {"high": 0.9, "medium": 0.6, "low": 0.3}.get(confidence.lower())
        if not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1 or not isinstance(note.get("note"), str):
            raise ValueError("triage notes require numeric confidence from 0 through 1 (or low/medium/high) and a text note")
        global_index = offset + expected
        if global_index >= finding_count:
            raise ValueError("triage findingIndex is outside the recorded finding set")
        normalized.append({"findingIndex": global_index, **verdict_fields(note, verdict), "confidence": confidence, "note": bounded_text(note["note"], 2000)})
    return {"findingNotes": normalized, "findingOffset": offset}


def command(ident: str, args: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    if ident not in ADAPTERS:
        raise ValueError(f"unknown adapter: {ident}")
    spec = ADAPTERS[ident]
    if 'timeoutSeconds' in args and ident != 'clamav':
        raise ValueError('timeoutSeconds is supported only for clamav')
    if ident == 'clamav':
        budget = args.get('timeoutSeconds', 3600)
        if type(budget) is not int or not 60 <= budget <= 3600:
            raise ValueError('timeoutSeconds must be an integer from 60 through 3600')
        spec = {**spec, 'timeout': budget + 15}
    exe = trusted_executable(spec["exe"]) if spec.get("requiresRoot") else (shutil.which(spec["exe"]) or spec["exe"])
    if spec.get("requiresRoot") and not exe:
        raise ValueError(f"root-required adapter executable is unavailable or not trusted: {spec['exe']}")
    argv = [exe, *spec["argv"](args)]
    if ident == 'clamav':
        timeout_exe = trusted_executable('timeout')
        if not timeout_exe:
            raise ValueError('ClamAV requires a trusted GNU timeout executable for privileged timeout enforcement')
        argv = [timeout_exe, '--signal=TERM', '--kill-after=5s', f'{budget}s', *argv]
    if spec.get("requiresRoot"):
        sudo = trusted_executable("sudo")
        if not sudo:
            raise ValueError("root-required adapter needs a trusted sudo binary")
        argv = [sudo, "-n", *argv]
    return spec, argv


def trusted_executable(name: str) -> str | None:
    """Resolve binaries used under sudo without trusting a user-controlled PATH."""
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", name):
        return None
    for directory in TRUSTED_BIN_DIRS:
        candidate = Path(directory) / name
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022:
            return str(candidate)
    return None


def normalize_osquery(output: str) -> tuple[list[dict[str, Any]], list[str]]:
    text = output.strip()
    if not text:
        return [], ["osquery returned empty output"]
    try:
        rows = json.loads(text)
    except json.JSONDecodeError:
        return [], ["osquery did not return valid JSON; raw output could not be parsed."]
    if not isinstance(rows, list):
        return [], ["osquery did not return a JSON array; raw output could not be parsed."]
    if not rows:
        return [], ["osquery returned 0 unlinked or empty-path processes"]
    findings: list[dict[str, Any]] = []
    for row in rows[:200]:
        if not isinstance(row, dict):
            continue
        pid = row.get("pid", "?")
        name = row.get("name") or "unknown"
        uid = row.get("uid", "?")
        path = str(row.get("path") or "")
        findings.append({
            "adapter": "osquery",
            "severity": "high",
            "title": f"Process running without on-disk binary: pid={pid} name={name} uid={uid}",
            "location": path,
        })
    return findings, []


def normalize_lynis(output: str) -> tuple[list[dict[str, Any]], list[str]]:
    cleaned = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', output)
    lines = [line.strip() for line in cleaned.splitlines() if line.strip()]
    findings: list[dict[str, Any]] = []
    observations: list[str] = []
    seen_titles: set[str] = set()
    section: str | None = None

    def add_finding(severity: str, title: str, rule_id: str = "") -> None:
        key = f"{rule_id}:{title}".lower()
        if key in seen_titles or len(findings) >= 200:
            return
        seen_titles.add(key)
        item: dict[str, Any] = {"adapter": "lynis", "severity": severity, "title": title[:500]}
        if rule_id:
            item["ruleId"] = rule_id
        findings.append(item)

    for line in lines:
        if re.match(r"^Warnings\s*\(\d+\)\s*:?$", line, re.I):
            section = "warnings"
            continue
        if re.match(r"^Suggestions\s*\(\d+\)\s*:?$", line, re.I):
            section = "suggestions"
            continue
        if re.match(r"^={3,}$|^-{3,}$", line):
            continue
        if re.match(r"^(?:Lynis security scan details|Follow-up|Scan details|Hardening index)\b", line, re.I):
            section = None
        if section == "warnings" and line.startswith("!"):
            body = line.lstrip("! ").strip()
            rule_match = re.search(r"\[([A-Z]{2,}-\d+)\]\s*$", body)
            rule_id = rule_match.group(1) if rule_match else ""
            add_finding("high", body, rule_id)
            continue
        if section == "suggestions" and line.startswith("*"):
            body = line.lstrip("* ").strip()
            rule_match = re.search(r"\[([A-Z]{2,}-\d+)\]\s*$", body)
            rule_id = rule_match.group(1) if rule_match else ""
            add_finding("review", body, rule_id)
            continue
        if re.search(r"\b(WARNING|SUGGESTION)\b", line, re.I):
            rule_match = re.search(r"\[([A-Z]{2,}-\d+)\]", line)
            rule_id = rule_match.group(1) if rule_match else ""
            sev = "high" if re.search(r"\bWARNING\b", line, re.I) else "review"
            add_finding(sev, line, rule_id)
        elif len(observations) < 200:
            observations.append(line[:500])
    return findings, observations


def normalize_debsecan(output: str) -> tuple[list[dict[str, Any]], list[str]]:
    cleaned = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', output)
    raw_lines = [line.rstrip() for line in cleaned.splitlines() if line.strip()]
    findings: list[dict[str, Any]] = []
    observations: list[str] = []
    current: dict[str, Any] | None = None
    header_re = re.compile(r"^((?:CVE|DSA|USN)-[A-Za-z0-9-]+)\b(.*)$", re.I)

    def flush() -> None:
        nonlocal current
        if current is not None and len(findings) < 200:
            findings.append(current)
        current = None

    for raw in raw_lines:
        stripped = raw.strip()
        match = header_re.match(stripped)
        if match and not raw.startswith((" ", "\t")):
            flush()
            rule_id = match.group(1).upper()
            rest = match.group(2).strip()
            sev = "review"
            low_rest = rest.lower()
            if "high urgency" in low_rest:
                sev = "high"
            elif "medium urgency" in low_rest:
                sev = "medium"
            elif "low urgency" in low_rest:
                sev = "low"
            current = {
                "adapter": "debsecan",
                "ruleId": rule_id,
                "severity": sev,
                "title": stripped[:500],
            }
            # One-line debsecan format: "CVE-2024-1234 pkgname (remotely exploitable, ...)"
            pkg_match = re.match(r"^([a-z0-9][a-z0-9+.-]+)\b", rest)
            if pkg_match and not rest.startswith("("):
                current["library"] = pkg_match.group(1)
            continue
        if current is not None:
            inst_match = re.match(r"^installed:\s*(\S+)(?:\s+(\S+))?", stripped, re.I)
            if inst_match:
                current["library"] = inst_match.group(1)
                if inst_match.group(2):
                    current["installedVersion"] = inst_match.group(2)
                continue
            fix_match = re.search(r"\bfixed in\s+([^\s)]+)", stripped, re.I)
            if fix_match:
                current["fixedVersion"] = fix_match.group(1)
                continue
            if len(current["title"]) < 350 and not stripped.startswith("("):
                current["title"] = f"{current['title']} — {stripped}"[:500]
        elif len(observations) < 200:
            observations.append(stripped[:500])
    flush()
    return findings, observations


def normalize_output(adapter: str, output: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Keep inventory separate from a security finding.

    A listening socket or enabled unit is evidence to review, not proof of a
    compromise.  Only adapter-specific warning signatures become findings.
    """
    if adapter == "osquery":
        return normalize_osquery(output)
    if adapter == "lynis":
        return normalize_lynis(output)
    if adapter == "debsecan":
        return normalize_debsecan(output)
    output = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', output)
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    patterns: dict[str, re.Pattern[str]] = {
        "clamav": re.compile(r"\bFOUND$", re.I),
        "rkhunter": re.compile(r"\b(Warning|Rootkit|Suspicious)\b", re.I),
        "chkrootkit": re.compile(r"\b(INFECTED|Vulnerable|Warning)\b", re.I),
        "aide": re.compile(r"^(?:added|removed|changed)\b|\b(?:Added|Removed|Changed)\b"),
        "rpm-verify": re.compile(r"^[.A-Z?]{8,9}\s"),
        "nmap-local": re.compile(r"\bopen\b", re.I),
        "debsums": re.compile(r"^/"),
        "journal-warnings": re.compile(r".+"),
    }
    matcher = patterns.get(adapter)
    matched = [line for line in lines if matcher and matcher.search(line)]
    if adapter == 'chkrootkit':
        matched = [line for line in matched if not re.search(r'\bnot (?:infected|vulnerable)\b', line, re.I)]
    if adapter == 'journal-warnings':
        matched = [line for line in matched if not line.startswith('--')]
    findings = [{"adapter": adapter, "severity": "review", "title": line[:500]} for line in matched[:200]]
    observations = [line[:500] for line in lines[:200] if line not in matched]
    return findings, observations


def normalize_docker_inspect(output: str) -> tuple[list[dict[str, Any]], list[str]]:
    try:
        raw = json.loads(output)
    except json.JSONDecodeError:
        return [], ["Docker inspect did not return JSON; review the redacted command diagnostic."]
    containers = raw if isinstance(raw, list) else [raw]
    findings: list[dict[str, Any]] = []
    observations: list[str] = []
    for container in containers[:1]:
        if not isinstance(container, dict): continue
        host = container.get("HostConfig") if isinstance(container.get("HostConfig"), dict) else {}
        config = container.get("Config") if isinstance(container.get("Config"), dict) else {}
        if host.get("Privileged") is True: findings.append({"adapter": "docker-inspect", "severity": "high", "title": "Container is privileged"})
        if host.get("NetworkMode") == "host": findings.append({"adapter": "docker-inspect", "severity": "high", "title": "Container uses host networking"})
        if host.get("PidMode") == "host" or host.get("IpcMode") == "host": findings.append({"adapter": "docker-inspect", "severity": "high", "title": "Container shares a host namespace"})
        caps = host.get("CapAdd")
        if isinstance(caps, list) and caps: findings.append({"adapter": "docker-inspect", "severity": "review", "title": "Container adds Linux capabilities beyond Docker defaults"})
        options = host.get("SecurityOpt")
        if isinstance(options, list) and any("unconfined" in str(option).lower() for option in options): findings.append({"adapter": "docker-inspect", "severity": "high", "title": "Container disables a confinement profile"})
        mounts = container.get("Mounts") if isinstance(container.get("Mounts"), list) else []
        if any(isinstance(mount, dict) and str(mount.get("Source")) == "/" for mount in mounts): findings.append({"adapter": "docker-inspect", "severity": "high", "title": "Container mounts the host root filesystem"})
        if any(isinstance(mount, dict) and str(mount.get("Destination")) == "/var/run/docker.sock" for mount in mounts): findings.append({"adapter": "docker-inspect", "severity": "high", "title": "Container receives the Docker socket"})
        user = config.get("User")
        if user in (None, "", "0", "root"): observations.append("Container process is configured to run as root or leaves the user unspecified")
    return findings[:200], observations[:200]


def normalize_docker_security_options(output: str) -> tuple[list[dict[str, Any]], list[str]]:
    try:
        options = json.loads(output)
    except json.JSONDecodeError:
        return [], ["Docker security-option query did not return JSON; raw output was withheld."]
    if not isinstance(options, list):
        return [], ["Docker daemon returned a non-list security-option response; raw output was withheld."]
    safe_options = [bounded_text(item, 120) for item in options if isinstance(item, str) and item.strip()]
    joined_lower = " ".join(safe_options).lower()
    findings: list[dict[str, Any]] = []
    observations: list[str] = [
        f"Docker daemon reports {len(safe_options)} configured security options"
        + (f": {', '.join(safe_options[:20])}" if safe_options else "")
    ]
    if not safe_options:
        findings.append({"adapter": "docker-security-options", "severity": "medium", "title": "Docker daemon reports no configured security options (seccomp/AppArmor/SELinux/userns)"})
    elif not any(token in joined_lower for token in ("seccomp", "apparmor", "selinux", "rootless", "userns")):
        findings.append({"adapter": "docker-security-options", "severity": "review", "title": "Docker daemon security options do not include seccomp, AppArmor, SELinux, userns, or rootless mode"})
    return findings, observations


def normalize_service_probe(adapter: str, output: str, error: str = "") -> tuple[list[dict[str, Any]], list[str]]:
    combined = "\n".join(part for part in (output, error) if part).strip()
    text = combined.lower()
    if adapter == "nginx-config":
        findings: list[dict[str, Any]] = []
        observations: list[str] = []
        for line in combined.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            low = stripped.lower()
            if "test is successful" in low:
                observations.append("Nginx configuration syntax check completed successfully")
            elif any(level in low for level in ("[emerg]", "[alert]", "[crit]", "[error]", "test failed")):
                findings.append({"adapter": adapter, "severity": "high", "title": bounded_text(stripped, 300)})
            elif "[warn]" in low:
                findings.append({"adapter": adapter, "severity": "review", "title": bounded_text(stripped, 300)})
        return findings[:200], observations[:200]
    if adapter == "postgres-status":
        if "rejecting" in text or "no response" in text:
            return [{"adapter": adapter, "severity": "review", "title": "PostgreSQL is not accepting the local readiness probe"}], []
        if "accepting connections" in text or output.strip():
            return [], ["PostgreSQL is accepting local connections"]
        return [], []
    if adapter == "redis-info":
        if "noauth" in text or "authentication required" in text or "wrongpass" in text:
            return [], ["Redis requires authentication (unauthenticated local INFO probe rejected)"]
        if "redis_version:" in text:
            meta = []
            for line in output.splitlines():
                key, sep, val = line.strip().partition(":")
                if sep and key in {"redis_version", "redis_mode", "tcp_port", "os"}:
                    meta.append(f"{key}={val.strip()}")
            findings = [{"adapter": adapter, "severity": "high", "title": "Redis accepted an unauthenticated local INFO server query"}]
            observations = [f"Redis metadata: {', '.join(meta)}"] if meta else ["Redis returned INFO server without authentication"]
            return findings, observations
        return [], [f"{adapter} returned a local read-only status response"] if output.strip() else []
    if adapter == "mongodb-status":
        if any(marker in text for marker in ("authenticationfailed", "unauthorized", "requires authentication", "command serverstatus requires authentication")):
            return [], ["MongoDB requires authentication (unauthenticated local serverStatus probe rejected)"]
        if output.strip():
            try:
                status_doc = json.loads(output.strip())
            except json.JSONDecodeError:
                return [], ["MongoDB probe returned non-JSON output; raw output was withheld."]
            if isinstance(status_doc, dict):
                findings = [{"adapter": adapter, "severity": "high", "title": "MongoDB accepted an unauthenticated local serverStatus query"}]
                observations = []
                transport = status_doc.get("transportSecurity")
                if not transport:
                    findings.append({"adapter": adapter, "severity": "review", "title": "MongoDB serverStatus reports no transportSecurity (TLS) details"})
                else:
                    observations.append("MongoDB serverStatus includes transportSecurity metadata")
                if status_doc.get("security"):
                    observations.append("MongoDB serverStatus includes security metadata")
                return findings, observations
        return [], []
    if adapter == "mysql-status":
        if "access denied" in text:
            return [], ["MySQL/MariaDB rejected unauthenticated local socket status probe (Access denied)"]
        if "uptime:" in text:
            return [{"adapter": adapter, "severity": "review", "title": "MySQL/MariaDB accepted a local socket status query without explicit credentials (verify unix_socket or anonymous access)"}], ["MySQL/MariaDB local socket status returned uptime metadata"]
        return [], [f"{adapter} returned a local read-only status response"] if output.strip() else []
    if adapter == "clickhouse-version":
        if "authentication failed" in text or "password is incorrect" in text:
            return [], ["ClickHouse requires authentication (unauthenticated local query rejected)"]
        if output.strip():
            version = bounded_text(output.strip().splitlines()[0], 80)
            return [{"adapter": adapter, "severity": "review", "title": "ClickHouse accepted an unauthenticated local version query"}], [f"ClickHouse server version: {version}"]
        return [], []
    return [], []


def normalize_image_scan(adapter: str, output: str) -> tuple[list[dict[str, Any]], list[str]]:
    if adapter == "dockle-image":
        findings = []
        for line in output.splitlines():
            match = re.match(r"^(FATAL|WARN)\s*-\s*([A-Z0-9-]+):\s*(.+)$", line.strip())
            if match:
                findings.append({"adapter": adapter, "ruleId": match.group(2), "severity": "high" if match.group(1) == "FATAL" else "review", "title": match.group(3)[:300]})
        return findings[:200], []
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return [], ["Image scanner did not return parseable JSON; raw output was withheld."]
    findings: list[dict[str, Any]] = []
    if adapter == "trivy-image":
        results = data.get("Results", []) if isinstance(data, dict) else []
        for result in results if isinstance(results, list) else []:
            target = result.get("Target") if isinstance(result, dict) else None
            vulnerabilities = result.get("Vulnerabilities", []) if isinstance(result, dict) else []
            for vulnerability in vulnerabilities if isinstance(vulnerabilities, list) else []:
                if isinstance(vulnerability, dict):
                    findings.append({"adapter": adapter, "ruleId": vulnerability.get("VulnerabilityID"), "severity": vulnerability.get("Severity") or "review", "title": vulnerability.get("Title") or vulnerability.get("PkgName") or vulnerability.get("VulnerabilityID"), "library": vulnerability.get("PkgName"), "installedVersion": vulnerability.get("InstalledVersion"), "fixedVersion": vulnerability.get("FixedVersion"), "location": target})
    elif adapter == "grype-image":
        matches = data.get("matches", []) if isinstance(data, dict) else []
        for match in matches if isinstance(matches, list) else []:
            if not isinstance(match, dict): continue
            vulnerability = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
            artifact = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}
            fix = vulnerability.get("fix") if isinstance(vulnerability.get("fix"), dict) else {}
            findings.append({"adapter": adapter, "ruleId": vulnerability.get("id"), "severity": vulnerability.get("severity") or "review", "title": vulnerability.get("description") or vulnerability.get("id"), "library": artifact.get("name"), "installedVersion": artifact.get("version"), "fixedVersion": ", ".join(fix.get("versions", [])) if isinstance(fix.get("versions"), list) else None})
    return findings[:200], []


def parse_ingested_report(value: Any, adapter: str | None = None) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if isinstance(value, dict) and isinstance(value.get("runs"), list):
        for run in value["runs"]:
            for result in run.get("results", []) if isinstance(run, dict) else []:
                if not isinstance(result, dict): continue
                location = ((result.get("locations") or [{}])[0].get("physicalLocation") or {}) if isinstance(result.get("locations"), list) else {}
                region = location.get("region") if isinstance(location, dict) else {}
                artifact = location.get("artifactLocation") if isinstance(location, dict) else {}
                findings.append({"adapter": adapter or "sarif", "ruleId": result.get("ruleId"), "severity": str(result.get("level") or "review").upper(), "title": result.get("message", {}).get("text", "") if isinstance(result.get("message"), dict) else "", "location": artifact.get("uri") if isinstance(artifact, dict) else None, "line": region.get("startLine") if isinstance(region, dict) else None})
    elif isinstance(value, dict) and isinstance(value.get("findings"), list):
        findings = [item for item in value["findings"] if isinstance(item, dict)][:200]
    elif isinstance(value, dict) and isinstance(value.get("matches"), list):
        for match in value["matches"][:200]:
            if not isinstance(match, dict): continue
            vulnerability = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
            artifact = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}
            findings.append({"adapter": adapter or "report", "ruleId": vulnerability.get("id"), "severity": vulnerability.get("severity") or "review", "title": vulnerability.get("description") or vulnerability.get("id"), "library": artifact.get("name"), "installedVersion": artifact.get("version")})
    elif isinstance(value, list):
        findings = [item for item in value if isinstance(item, dict)][:200]
    return [{"adapter": bounded_text(item.get("adapter", adapter or "report"), 80), "ruleId": bounded_text(item.get("ruleId", item.get("id", "")), 160), "severity": bounded_text(item.get("severity", "review"), 40), "title": bounded_text(item.get("title", item.get("message", "Imported finding"))), "location": bounded_text(item.get("location", item.get("path", "")), 512), "line": item.get("line"), "library": bounded_text(item.get("library", item.get("package", "")), 160), "installedVersion": bounded_text(item.get("installedVersion", item.get("version", "")), 160), "fixedVersion": bounded_text(item.get("fixedVersion", ""), 160)} for item in findings]


def finding_value(finding: dict[str, Any], names: tuple[str, ...]) -> Any:
    for name in names:
        value = finding.get(name)
        if value not in (None, ""): return value
    return None


def finding_location_or_library(finding: dict[str, Any]) -> str:
    location = finding_value(finding, ("location", "path", "file", "uri"))
    line = finding_value(finding, ("line", "lineNumber", "startLine"))
    library = finding_value(finding, ("library", "package", "component"))
    parts = [f"{location}:{line}" if location and line else str(location) for _ in [0] if location]
    if library and str(library) != str(location): parts.append(str(library))
    return "; ".join(parts) if parts else "—"


def finding_title(finding: dict[str, Any]) -> str:
    identifier = finding_value(finding, ("ruleId", "id", "cve", "advisory"))
    title = finding_value(finding, ("title", "message"))
    return f"{identifier}: {title}" if identifier and title else str(title or identifier or "System scanner finding")


def scanner_recovery(run: dict[str, Any]) -> str:
    adapter = str(run.get("adapter") or "scanner")
    steps = {"clamav": "Update trusted ClamAV signatures outside this workflow, then preview and rerun the scan.", "aide": "Verify AIDE configuration and a trusted baseline; do not initialize one on a possibly compromised host.", "lynis": "Rerun the previewed Lynis audit with required read permissions and inspect its redacted diagnostic.", "nmap-local": "Confirm target ownership and lifecycle consent, then rerun only the previously previewed literal-IP probe.", "tshark-summary": "Check the interface, duration and capture limits before a newly approved rerun; TShark may create temporary packet capture files.", "debsecan": "Refresh the local distribution advisory data through normal system administration, then rerun and validate backport status."}
    diagnostic = bounded_text(run.get("stderrSnippet", ""), 500)
    return steps.get(adapter, "Rerun the identical previewed command after resolving the recorded diagnostic.") + (f" Diagnostic: {diagnostic}" if diagnostic else "")


def markdown_bar(value: int, maximum: int, width: int = 24) -> str:
    """Return a portable, text-only bar for Markdown viewers without charts."""
    if value <= 0 or maximum <= 0:
        return "—"
    return "█" * max(1, round(value / maximum * width))


def assessment_summary(title: str, assessment: Any) -> list[str]:
    """Render compact AI/reviewer counts; detailed notes stay by priority finding."""
    if not isinstance(assessment, dict):
        return []
    notes = assessment.get("findingNotes", [])
    if not isinstance(notes, list):
        return []
    counts: dict[str, int] = {}
    for note in notes:
        if isinstance(note, dict):
            classification = str(note.get("classification", "needs_review"))
            counts[classification] = counts.get(classification, 0) + 1
    lines = [f"### {title}", "", "Это advisory-оценка, а не подтверждённый факт сканера.", "", "| Классификация | Находок |", "| --- | ---: |"]
    for classification, count in sorted(counts.items()):
        lines.append(f"| {safe_text(classification, 40)} | {count} |")
    if not counts:
        lines.append("| not assessed | 0 |")
    lines.append("")
    return lines


def mermaid_label(value: Any, limit: int = 80) -> str:
    """Keep evidence-derived labels safe for a Mermaid flowchart node."""
    return (bounded_text(value, limit).replace('"', "'").replace("`", "'").replace("[", "(").replace("]", ")").replace("{", "(").replace("}", ")").replace("\n", " ") or "—")


def relationship_graph(scanners: list[dict[str, Any]], skipped: list[dict[str, Any]], selected: list[str]) -> tuple[list[str], list[str]]:
    """Build a bounded group -> adapter -> evidence-component relationship view."""
    category_to_group = {category: group for group, data in SCAN_GROUPS.items() for category in data["categories"]}
    relationships: list[tuple[str, str, str, int]] = []
    for scanner in scanners:
        adapter = str(scanner.get("adapter", "unknown"))
        group = category_to_group.get(str(scanner.get("category", "")), "host")
        findings = scanner.get("findings", []) if isinstance(scanner.get("findings"), list) else []
        components: dict[str, int] = {}
        for finding in findings:
            if isinstance(finding, dict):
                component = finding_location_or_library(finding)
                components[component] = components.get(component, 0) + 1
        if not components:
            relationships.append((group, adapter, "no normalized finding", 0))
        else:
            relationships.extend((group, adapter, component, count) for component, count in components.items())
    for item in skipped:
        adapter = str(item.get("adapter", "unknown"))
        group = next((group for group, data in SCAN_GROUPS.items() if any(ADAPTERS.get(adapter, {}).get("category") == category for category in data["categories"])), "host")
        relationships.append((group, adapter, "skipped", 0))
    relationships = [item for item in relationships if item[0] in selected]
    relationships = relationships[:100]
    table = ["## Relationship graph", "", "Связи показывают только записанные результаты и выбранные группы; это не граф причинности или доказательство эксплуатации. Таблица остаётся читаемой, если Markdown-клиент не поддерживает Mermaid.", "", "| Group | Adapter | Evidence component | Findings |", "| --- | --- | --- | ---: |"]
    table.extend(f"| {safe_text(group, 40)} | {safe_text(adapter, 80)} | {safe_text(component, 180)} | {count} |" for group, adapter, component, count in relationships)
    if not relationships:
        table.append("| — | — | No recorded relationships | 0 |")
    graph = ["```mermaid", "flowchart LR"]
    groups = {group for group, _, _, _ in relationships}
    group_ids = {group: f"g{index}" for index, group in enumerate(sorted(groups))}
    adapters = {(group, adapter) for group, adapter, _, _ in relationships}
    adapter_ids = {key: f"a{index}" for index, key in enumerate(sorted(adapters))}
    components = sorted({component for _, _, component, _ in relationships})[:60]
    component_ids = {component: f"c{index}" for index, component in enumerate(components)}
    for group, ident in group_ids.items():
        graph.append(f'    {ident}["{mermaid_label(group)}"]')
    for (group, adapter), ident in adapter_ids.items():
        scanner = next((item for item in scanners if item.get("adapter") == adapter), {})
        status = scanner.get("resultStatus", "skipped")
        graph.append(f'    {ident}["{mermaid_label(adapter)} ({mermaid_label(status, 30)})"]')
        graph.append(f"    {group_ids[group]} --> {ident}")
    for component, ident in component_ids.items():
        graph.append(f'    {ident}["{mermaid_label(component)}"]')
    for group, adapter, component, _ in relationships:
        if component in component_ids:
            graph.append(f"    {adapter_ids[(group, adapter)]} --> {component_ids[component]}")
    if len({component for _, _, component, _ in relationships}) > len(component_ids):
        graph.append('    more["additional components omitted"]')
        for group, adapter, component, _ in relationships:
            if component not in component_ids:
                graph.append(f"    {adapter_ids[(group, adapter)]} --> more")
    graph.append("```")
    return table + [""] , graph + [""]


def completed_result(base: dict[str, Any], spec: dict[str, Any], ident: str, return_code: int, output: str, error: str) -> dict[str, Any]:
    if ident == "docker-inspect":
        findings, observations = normalize_docker_inspect(output)
    elif ident == "docker-security-options":
        findings, observations = normalize_docker_security_options(output)
    elif ident in {"trivy-image", "grype-image", "dockle-image"}:
        findings, observations = normalize_image_scan(ident, output)
    elif spec.get("serviceProbe") or ident == "nginx-config":
        findings, observations = normalize_service_probe(ident, output, error)
    else:
        findings, observations = normalize_output(ident, output)
    auth_enforced = ident in {"redis-info", "mongodb-status", "mysql-status", "clickhouse-version"} and any(
        "requires authentication" in obs.lower() or "rejected unauthenticated" in obs.lower() for obs in observations
    )
    status = "complete" if return_code == 0 or (return_code == 1 and (findings or auth_enforced)) else "incomplete" if return_code == 1 else "failed"
    if ident == 'debsums':
        status = 'complete' if return_code in (0, 2) else 'failed'
    elif ident == 'aide':
        status = 'complete' if 0 <= return_code <= 7 else 'failed'
    elif ident == 'clamav':
        status = 'complete' if return_code in (0, 1) else 'failed'
    parse_failed = any(
        "did not return parseable json" in obs.lower()
        or "did not return valid json" in obs.lower()
        or "did not return a json array" in obs.lower()
        or "did not return json" in obs.lower()
        or "returned non-json output" in obs.lower()
        or "non-list security-option response" in obs.lower()
        for obs in observations
    )
    if parse_failed and status == "complete":
        status = "incomplete"
    if not findings and ((ident == 'debsums' and return_code == 2) or (ident == 'aide' and 1 <= return_code <= 7) or (ident == 'clamav' and return_code == 1)):
        findings.append({'adapter': ident, 'severity': 'review', 'title': f'Scanner exit code {return_code} reports findings; details could not be parsed'})
        status = 'incomplete'
    snippets = {"stdoutSnippet": output[:4000], "stderrSnippet": error[:4000]} if not spec.get("sensitiveOutput") else ({"stdoutSnippet": bounded_text(output, 4000), "stderrSnippet": bounded_text(error, 4000)} if spec.get("trustedAi") else {"stdoutSnippet": "[WITHHELD: normalized security fields only]", "stderrSnippet": "[WITHHELD: normalized security fields only]"})
    return redact({**base, "execution": "executed", "processStarted": True, "resultStatus": status, "exitCode": return_code, "findings": findings, "observations": observations, "counts": {"findings": len(findings), "observations": len(observations)}, **snippets})


def run_one(root: Path, args: dict[str, Any], virtual: bool) -> dict[str, Any]:
    ident = args.get("adapter")
    if not isinstance(ident, str):
        raise ValueError("adapter must be a string")
    spec, argv = command(ident, args)
    result_spec = {**spec, "trustedAi": bool(args.get("_trustedAi"))}
    base = {"adapter": ident, "category": spec["category"], "host": read_os_release(), "requiresRoot": spec.get("requiresRoot", False), "requiresNetwork": spec.get("network", False), "requiresActiveNetwork": spec.get("active", False), "requiresTrafficCapture": spec.get("traffic", False), "requiresServiceProbe": spec.get("serviceProbe", False), "command": {"argv": argv, "currentDir": str(root)}}
    if virtual:
        return {**base, "execution": "virtual", "processStarted": False, "resultStatus": "not_executed", "findings": []}
    if (trusted_executable(spec["exe"]) if spec.get("requiresRoot") else shutil.which(spec["exe"])) is None:
        raise ValueError(f"scanner executable unavailable or not trusted: {spec['exe']}")
    if spec.get("requiresRoot") and trusted_executable("sudo") is None:
        raise ValueError("root-required adapter needs a trusted sudo binary")
    completed = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=spec["timeout"], check=False)
    stdout_limit = MAX_JSON_OUTPUT if ident in JSON_OUTPUT_ADAPTERS else MAX_OUTPUT
    raw_output = completed.stdout or ""
    raw_error = completed.stderr or ""
    truncated = len(raw_output) > stdout_limit or len(raw_error) > MAX_OUTPUT
    output = raw_output[:stdout_limit]
    error = raw_error[:MAX_OUTPUT]
    result = completed_result(base, result_spec, ident, completed.returncode, output, error)
    if truncated:
        result.update({"outputTruncated": True, "partial": True, "resultStatus": "incomplete"})
    return result


def start_job(root: Path, args: dict[str, Any]) -> dict[str, Any]:
    ident = args.get("adapter")
    if not isinstance(ident, str): raise ValueError("adapter must be a string")
    spec, argv = command(ident, args)
    if not spec.get("background"): return run_one(root, args, False)
    if (trusted_executable(spec["exe"]) if spec.get("requiresRoot") else shutil.which(spec["exe"])) is None: raise ValueError(f"scanner executable unavailable or not trusted: {spec['exe']}")
    job_id = str(time.time_ns())
    job_dir = run_directory(root, job_id, create=True)
    stdout_path, stderr_path, result_path, launch_path = job_dir / "stdout.log", job_dir / "stderr.log", job_dir / "result.json", job_dir / "launch"
    base = {"adapter": ident, "category": spec["category"], "host": read_os_release(), "requiresRoot": spec.get("requiresRoot", False), "requiresNetwork": spec.get("network", False), "requiresActiveNetwork": spec.get("active", False), "requiresTrafficCapture": spec.get("traffic", False), "requiresServiceProbe": spec.get("serviceProbe", False), "command": {"argv": argv, "currentDir": str(root)}}
    stored_spec = {"category": spec["category"], "sensitiveOutput": spec.get("sensitiveOutput", False), "trustedAi": bool(args.get("_trustedAi")), "serviceProbe": spec.get("serviceProbe", False)}
    state_path_value = job_dir / "job-state.json"
    state = {"root": str(root), "runId": args.get("runId"), "pid": None, "status": "starting", "base": base, "spec": stored_spec, "adapter": ident, "stdoutPath": str(stdout_path), "stderrPath": str(stderr_path), "resultPath": str(result_path), "startedAt": datetime.now(timezone.utc).replace(microsecond=0).isoformat(), "startedAtEpoch": time.time()}
    atomic_write(state_path_value, json.dumps(state, ensure_ascii=False, indent=2) + "\n", replace=False)
    worker = "import json,os,signal,subprocess,sys,pathlib,time; d=json.loads(sys.argv[1]); state=pathlib.Path(d['state']); saved=json.loads(state.read_text(encoding='utf-8')); saved.update({'pid':os.getpid(),'status':'running'}); tmp=state.with_suffix('.tmp'); tmp.write_text(json.dumps(saved),encoding='utf-8'); os.replace(tmp,state); launch=pathlib.Path(d['launch']); deadline=time.time()+30\nwhile not launch.exists() and time.time() < deadline: time.sleep(0.05)\nif not launch.exists(): pathlib.Path(d['stderr']).write_text('job launch was not committed\\n',encoding='utf-8'); pathlib.Path(d['result']).write_text(json.dumps({'exitCode':125,'timedOut':False}),encoding='utf-8'); raise SystemExit(125)\nout=open(d['stdout'],'wb'); err=open(d['stderr'],'wb'); code=125; timed=False; p=None\ntry:\n p=subprocess.Popen(d['argv'],cwd=d['cwd'],stdout=out,stderr=err,start_new_session=True); code=p.wait(timeout=d['timeout'])\nexcept subprocess.TimeoutExpired:\n timed=True; err.write(b'job timeout\\n'); os.killpg(p.pid,signal.SIGTERM)\n try:\n  code=p.wait(timeout=5)\n except subprocess.TimeoutExpired:\n  os.killpg(p.pid,signal.SIGKILL); code=p.wait(timeout=5)\nfinally:\n out.close(); err.close(); result=pathlib.Path(d['result']); temp=result.with_suffix('.tmp'); temp.write_text(json.dumps({'exitCode':code,'timedOut':timed}),encoding='utf-8'); os.replace(temp,result)"
    worker_input = json.dumps({"argv": argv, "cwd": str(root), "stdout": str(stdout_path), "stderr": str(stderr_path), "result": str(result_path), "state": str(state_path_value), "launch": str(launch_path), "timeout": spec["timeout"]})
    process = None
    try:
        process = subprocess.Popen([sys.executable, "-c", worker, worker_input], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        state["pid"] = process.pid
        state["status"] = "running"
        atomic_write(state_path_value, json.dumps(state, ensure_ascii=False, indent=2) + "\n", replace=True)
        atomic_write(launch_path, "launch\n", replace=False)
    except Exception:
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except (OSError, ProcessLookupError):
                pass
            try:
                process.wait(timeout=5)
            except (subprocess.TimeoutExpired, OSError):
                try: os.killpg(process.pid, signal.SIGKILL)
                except OSError: pass
        raise
    JOBS[job_id] = {**state, "process": process}
    return {**base, "execution": "started", "processStarted": True, "resultStatus": "running", "jobId": job_id, "pollAfterSeconds": 5}


def poll_job(root: Path, job_id: Any) -> dict[str, Any]:
    if not isinstance(job_id, str): raise ValueError("jobId must be a string")
    job_dir = run_directory(root, job_id, create=False)
    state_path = job_dir / "job-state.json"
    if not state_path.is_file(): raise ValueError("unknown or expired jobId")
    job = json.loads(read_regular_file(state_path, MAX_OUTPUT))
    if job.get("root") != str(root): raise ValueError("jobId belongs to a different report directory")
    result_path = Path(job["resultPath"])
    if not result_path.is_file():
        if not isinstance(job.get("pid"), int):
            if time.time() - float(job.get("startedAtEpoch", time.time())) > 60:
                return {"jobId": job_id, "execution": "finished_without_result", "resultStatus": "failed", "processStarted": False, "stderrSnippet": "job remained in starting state; no scanner was launched"}
            return {"jobId": job_id, "execution": "starting", "resultStatus": "running", "processStarted": False, "pollAfterSeconds": 5}
        try:
            os.kill(int(job["pid"]), 0)
        except ProcessLookupError:
            return {"jobId": job_id, "execution": "finished_without_result", "resultStatus": "failed", "processStarted": True, "stderrSnippet": "job exited before writing a result; inspect job logs"}
        except PermissionError:
            pass
        return {"jobId": job_id, "execution": "running", "resultStatus": "running", "processStarted": True, "pollAfterSeconds": 5}
    result_meta = json.loads(read_regular_file(result_path, MAX_OUTPUT))
    stdout_limit = MAX_JSON_OUTPUT if job["adapter"] in JSON_OUTPUT_ADAPTERS else MAX_OUTPUT
    output = read_job_output(Path(job["stdoutPath"]), stdout_limit)
    error = read_job_output(Path(job["stderrPath"]), MAX_OUTPUT)
    result = completed_result(job["base"], job["spec"], job["adapter"], int(result_meta.get("exitCode", 125)), output, error)
    result["jobId"] = job_id
    if Path(job["stdoutPath"]).stat().st_size > stdout_limit or Path(job["stderrPath"]).stat().st_size > MAX_OUTPUT:
        result.update({'outputTruncated': True, 'partial': True, 'resultStatus': 'incomplete'})
    if result_meta.get('timedOut') or (job['adapter'] == 'clamav' and result['exitCode'] in (124, 137)):
        result.update({'timedOut': True, 'partial': True, 'resultStatus': 'incomplete'})
        result['observations'].append('Scan interrupted by runtime limit or forced termination; coverage is incomplete.')
        result['counts']['observations'] = len(result['observations'])
    local_job = JOBS.get(job_id)
    if local_job:
        try:
            local_job["process"].wait(timeout=1)
            JOBS.pop(job_id, None)
        except subprocess.TimeoutExpired:
            pass
        except AttributeError:
            JOBS.pop(job_id, None)
    return result


def read_job_output(path: Path, limit: int = MAX_OUTPUT) -> str:
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('job output must be a regular file')
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(fd, 'rb') as handle:
        data = handle.read(limit + 1)
    return data[:limit].decode('utf-8', errors='replace') + ('\n[output truncated]' if len(data) > limit else '')


def wait_for_job(root: Path, job_id: Any, wait_seconds: Any = 5) -> dict[str, Any]:
    if type(wait_seconds) is not int or not 0 <= wait_seconds <= 10:
        raise ValueError('waitSeconds must be an integer from 0 through 10')
    deadline = time.monotonic() + wait_seconds
    while True:
        result = poll_job(root, job_id)
        remaining = deadline - time.monotonic()
        if result.get('resultStatus') != 'running' or remaining <= 0:
            return result
        time.sleep(min(0.25, remaining))


def store_scanner(run: dict[str, Any], result: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    normalized = normalize_entry('scanner', result, 0)
    key = hashlib.sha256(json.dumps([normalized['adapter'], normalized['command']], sort_keys=True).encode()).hexdigest()
    normalized['resultId'] = key
    for index, finding in enumerate(normalized['findings']):
        finding['fingerprint'] = finding_fingerprint(finding)
        finding['findingId'] = hashlib.sha256(json.dumps([run['startedAt'], key, index, finding], sort_keys=True).encode()).hexdigest()
    for previous in run['scannerResults']:
        if previous.get('resultId') == key:
            if previous != normalized:
                raise ValueError('Recorded scanner evidence is immutable; use a new lifecycle for a new scan')
            return previous, True
    run['scannerResults'].append(normalized)
    return normalized, False


def record_job(root: Path, run_id: Any, job_id: Any, wait_seconds: Any = 5) -> dict[str, Any]:
    if not isinstance(run_id, str) or not run_id.isdigit():
        raise ValueError("runId must be a Unix timestamp")
    if not isinstance(job_id, str):
        raise ValueError("jobId must be a string")
    job_dir = run_directory(root, job_id, create=False)
    state = json.loads(read_regular_file(job_dir / "job-state.json", MAX_OUTPUT))
    if state.get("runId") != run_id:
        raise ValueError("jobId belongs to a different lifecycle")
    result = wait_for_job(root, job_id, wait_seconds)
    if result.get("resultStatus") == "running":
        return {"jobId": job_id, "runId": run_id, "recorded": False, **result}
    run = started_run(root, run_id)
    normalized, duplicate = store_scanner(run, result)
    if not duplicate:
        save_run(root, run_id, run)
    return {"jobId": job_id, "runId": run_id, "recorded": True, "duplicate": duplicate, "resultStatus": normalized["resultStatus"], "counts": normalized["counts"], 'exitCode': normalized['exitCode'], 'stderrSnippet': normalized.get('stderrSnippet', ''), 'timedOut': normalized.get('timedOut', False), 'nextTool': 'system_read_run'}


def reconcile_results(root: Path, run_id: str, run: dict[str, Any]) -> None:
    pending = []
    known_jobs = {e.get('jobId') for e in run.get('executions', {}).values()}
    for child in (root / '.mnogovid' / 'system-scanner').iterdir():
        state_file = child / 'job-state.json'
        if child.name.isdigit() and not child.is_symlink() and state_file.is_file():
            job = json.loads(read_regular_file(state_file, MAX_REPORT))
            if job.get('runId') == run_id and child.name not in known_jobs:
                run.setdefault('executions', {})['recovered:' + child.name] = {'jobId': child.name}
    for execution in run.get('executions', {}).values():
        if 'jobId' in execution:
            result = poll_job(root, execution['jobId'])
            if result.get('resultStatus') == 'running':
                pending.append(execution['jobId'])
                continue
        else:
            result = execution.get('result')
        if result:
            store_scanner(run, result)
    save_run(root, run_id, run)
    if pending:
        raise ValueError('Scanner jobs still running; record/poll these jobs before triage or finalize: ' + ', '.join(pending))


def normalize_assessment(run: dict[str, Any], kind: str, entry: dict[str, Any]) -> dict[str, Any]:
    permission = 'aiTriage' if kind == 'host_ai_triage' else 'agentReview'
    if run.get('consent', {}).get(permission) is not True:
        raise ValueError('Assessment consent is required')
    findings = [f for s in run['scannerResults'] for f in s.get('findings', [])]
    if findings and all('findingId' in f for f in findings):
        lookup = {f['findingId']: i for i, f in enumerate(findings)}
        notes = entry.get('findingNotes')
        if not isinstance(notes, list) or not notes:
            raise ValueError('findingNotes must contain findings identified by findingId')
        seen = set()
        normalized = []
        for note in notes:
            ident = note.get('findingId') if isinstance(note, dict) else None
            if ident not in lookup or ident in seen:
                raise ValueError('Unknown or duplicate findingId; read the lifecycle AI batch again')
            seen.add(ident)
            clean = normalize_entry(kind, {'findingNotes': [{**note, 'findingIndex': 0}], 'findingOffset': lookup[ident]}, len(findings))['findingNotes'][0]
            clean['findingId'] = ident
            normalized.append(clean)
        return {'findingNotes': normalized}
    return normalize_entry(kind, entry, len(findings))


def state_path(root: Path, run_id: Any) -> Path:
    if not isinstance(run_id, str) or not run_id.isdigit():
        raise ValueError("runId must be a Unix timestamp")
    return root / ".mnogovid" / "system-scanner" / run_id / "run-state.json"


def save_run(root: Path, run_id: str, run: dict[str, Any]) -> None:
    directory = run_directory(root, run_id, create=True)
    atomic_write(directory / "run-state.json", safe_json(run) + "\n", replace=True)


def started_run(root: Path, run_id: Any) -> dict[str, Any]:
    if isinstance(run_id, str) and run_id in RUNS:
        return RUNS[run_id]
    path = run_directory(root, str(run_id), create=False) / "run-state.json"
    run = json.loads(read_regular_file(path))
    if run.get("reportDirectory") != str(root):
        raise ValueError("runId belongs to a different report directory")
    RUNS[str(run_id)] = run
    return run


def acquire_lifecycle_lock(root: Path) -> Path:
    scanner_root = root / ".mnogovid" / "system-scanner"
    ensure_private_directory(root / ".mnogovid")
    ensure_private_directory(scanner_root)
    lock = scanner_root / ".lifecycle.lock"
    try:
        descriptor = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(str(os.getpid()))
        return lock
    except FileExistsError as exc:
        try:
            info = os.lstat(lock)
            owner = int(read_regular_file(lock, 64).strip()) if stat.S_ISREG(info.st_mode) and _is_posix_private(info) else -1
            os.kill(owner, 0)
        except ProcessLookupError:
            lock.unlink(missing_ok=True)
            return acquire_lifecycle_lock(root)
        except (OSError, ValueError):
            pass
        raise ValueError("another lifecycle start is already in progress for this report directory") from exc


def existing_lifecycle(root: Path, mode: str, consent: dict[str, bool], scope_groups: list[str]) -> tuple[str, dict[str, Any]] | None:
    """Resume a still-open lifecycle after a client/MCP timeout instead of starting another scan."""
    scanner_root = root / ".mnogovid" / "system-scanner"
    if not scanner_root.is_dir() or scanner_root.is_symlink():
        return None
    for child in sorted(scanner_root.iterdir(), key=lambda item: item.name):
        if not child.name.isdigit() or child.is_symlink() or not child.is_dir():
            continue
        state = child / "run-state.json"
        if not state.is_file() or state.is_symlink():
            continue
        try:
            run = json.loads(read_regular_file(state, MAX_REPORT))
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        if run.get('finalizedReport'):
            continue
        if run.get("reportDirectory") != str(root):
            continue
        if run.get("mode") == mode and run.get("scopeGroups", list(SCAN_GROUPS)) == scope_groups:
            previous_consent = normalize_consent(run.get("consent", {}))
            if all(not was_granted or consent.get(key, False) for key, was_granted in previous_consent.items()):
                if previous_consent != consent:
                    run["consent"] = consent
                    save_run(root, child.name, run)
                RUNS[child.name] = run
                return child.name, run
        raise ValueError("an unfinished lifecycle already exists for this report directory; resume it or use a new report directory")
    return None


def duplicate_record(records: list[dict[str, Any]], kind: str, normalized: dict[str, Any]) -> bool:
    if kind == "preview":
        return any(item.get("adapter") == normalized.get("adapter") and item.get("command", {}).get("argv") == normalized.get("command", {}).get("argv") for item in records)
    if kind == "skipped":
        return any(item.get("adapter") == normalized.get("adapter") and item.get("reason") == normalized.get("reason") for item in records)
    return any(item == normalized for item in records)


def existing_job(root: Path, run_id: str, adapter: str, argv: list[str]) -> str | None:
    scanner_root = root / ".mnogovid" / "system-scanner"
    if not scanner_root.is_dir() or scanner_root.is_symlink():
        return None
    for child in scanner_root.iterdir():
        if not child.name.isdigit() or child.is_symlink() or not child.is_dir():
            continue
        state_path_value = child / "job-state.json"
        if not state_path_value.is_file() or state_path_value.is_symlink():
            continue
        try:
            state = json.loads(read_regular_file(state_path_value, MAX_OUTPUT))
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        base = state.get("base", {})
        if state.get("root") == str(root) and state.get("runId") == run_id and state.get("adapter") == adapter and base.get("command", {}).get("argv") == argv:
            return child.name
    return None


def render_report(root: Path, run: dict[str, Any], report_id: str, lifecycle_id: str | None = None) -> str:
    scanners = run["scannerResults"]
    findings = [finding for scanner in scanners for finding in scanner.get("findings", []) if isinstance(finding, dict)]
    notes = {item["findingIndex"]: item for item in (run.get("hostAiTriage") or {}).get("findingNotes", []) if isinstance(item, dict) and isinstance(item.get("findingIndex"), int)}
    agent_notes = {item["findingIndex"]: item for item in (run.get("agentReview") or {}).get("findingNotes", []) if isinstance(item, dict) and isinstance(item.get("findingIndex"), int)}
    completed = [item for item in scanners if item.get("resultStatus") == "complete"]
    incomplete = [item for item in scanners if item.get("resultStatus") == "incomplete"]
    failed = [item for item in scanners if item.get("resultStatus") == "failed"]
    skipped = run.get("skippedScanners", [])
    status_counts = {"complete": len(completed), "incomplete": len(incomplete), "failed": len(failed), "skipped": len(skipped)}
    severity_counts: dict[str, int] = {}
    for finding in findings:
        severity = str(finding.get("severity", "review") or "review").strip().lower()
        severity = severity if severity in {"critical", "high", "medium", "low", "review", "info"} else "review"
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    severity_order = ("critical", "high", "medium", "low", "review", "info")
    max_severity = max(severity_counts.values(), default=1)
    classifications = [str(item.get("classification", "")).lower() for item in notes.values()]
    if any(item == "true_positive" for item in classifications):
        verdict, explanation = "ACTION REQUIRED", "At least one host finding was assessed as likely real; review it before remediation."
    elif findings or incomplete or failed or skipped:
        verdict, explanation = "REVIEW REQUIRED", "Findings or incomplete coverage require human verification; this is not proof of compromise or cleanliness."
    else:
        verdict, explanation = "NO FINDINGS REPORTED", "Completed checks reported no normalized findings. Unobserved traffic and kernel-level stealth remain coverage limits."
    selected = run.get("scopeGroups", list(SCAN_GROUPS))
    selected_groups = ", ".join(selected)
    generated = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    lines = [
        "# Mnogovid System Scanner report", "",
        "## Verdict", "", f"**{verdict}.** {explanation}", "",
        "## Executive summary", "",
        "| Metric | Value | Interpretation |", "| --- | ---: | --- |",
        f"| Findings | {len(findings)} | Normalized security findings recorded |",
        f"| Observations | {sum(len(item.get('observations', [])) for item in scanners)} | Telemetry/inventory, not findings by themselves |",
        f"| Scanners complete | {len(completed)} | Exit status accepted as complete |",
        f"| Coverage gaps | {len(incomplete) + len(failed) + len(skipped)} | Incomplete, failed, or skipped checks |",
        f"| Selected groups | {safe_text(selected_groups, 300)} | Scope approved for this lifecycle |",
        "", "| Report directory | Mode | Started | Report ID |", "| --- | --- | --- | --- |",
        f"| {safe_text(root, 512)} | {safe_text(run['mode'], 40)} | {safe_text(run.get('startedAt', '—'), 40)} | {safe_text(report_id, 80)} |",
        "", "## What needs attention", ""
    ]
    if not findings:
        lines += ["No normalized findings were recorded. Review coverage gaps before treating the host as clean.", ""]
    else:
        lines += ["### Findings overview", "", "| # | Severity | Scanner | Title | Location / package | Finding ID | AI triage | Agent review |", "| ---: | --- | --- | --- | --- | --- | --- | --- |"]
        for index, finding in enumerate(findings):
            note = notes.get(index)
            classification = note.get("classification", "not assessed") if note else "not assessed"
            agent_classification = agent_notes.get(index, {}).get("classification", "not assessed")
            finding_id = str(finding.get("findingId") or "not assigned")
            lines.append(f"| {index + 1} | {safe_text(finding.get('severity', 'review'), 40)} | {safe_text(finding.get('adapter', 'unknown'), 80)} | {safe_text(finding_title(finding), 180)} | {safe_text(finding_location_or_library(finding), 180)} | `{markdown_code(finding_id[:12], 20)}` | {safe_text(classification, 40)} | {safe_text(agent_classification, 40)} |")
        lines.append("")
    lines += ["## Findings by severity", "", "| Severity | Count | Share | Graph |", "| --- | ---: | ---: | --- |"]
    for severity in severity_order:
        count = severity_counts.get(severity, 0)
        share = f"{count / len(findings) * 100:.1f}%" if findings else "0.0%"
        lines.append(f"| {severity} | {count} | {share} | {markdown_bar(count, max_severity)} |")
    lines += ["", "```mermaid", "xychart-beta", '    title "Findings by severity"', '    x-axis ["Critical", "High", "Medium", "Low", "Review", "Info"]', f'    y-axis "Findings" 0 --> {max(max_severity, 1)}', f"    bar [{', '.join(str(severity_counts.get(item, 0)) for item in severity_order)}]", "```", ""]
    lines += ["## Scanner status", "", "| Status | Scanners | Graph |", "| --- | ---: | --- |"]
    for status in ("complete", "incomplete", "failed", "skipped"):
        lines.append(f"| {status} | {status_counts[status]} | {markdown_bar(status_counts[status], max(status_counts.values(), default=1))} |")
    lines += ["", "```mermaid", "xychart-beta", '    title "Scanner status"', '    x-axis ["Complete", "Incomplete", "Failed", "Skipped"]', f'    y-axis "Scanners" 0 --> {max(max(status_counts.values(), default=1), 1)}', f"    bar [{', '.join(str(status_counts[item]) for item in ('complete', 'incomplete', 'failed', 'skipped'))}]", "```", ""]
    lines += ["## Coverage by group", "", "| Group | Selected | Planned adapters | Recorded | Complete | Gaps |", "| --- | --- | ---: | ---: | ---: | ---: |"]
    for group, metadata in SCAN_GROUPS.items():
        planned = [ident for ident, spec in ADAPTERS.items() if spec.get("category") in metadata["categories"]]
        recorded = [item for item in scanners if item.get("adapter") in planned]
        group_gaps = sum(item.get("resultStatus") in {"incomplete", "failed"} for item in recorded) + sum(item.get("adapter") in planned for item in skipped)
        lines.append(f"| {safe_text(group, 40)} | {'yes' if group in selected else 'no'} | {len(planned)} | {len(recorded)} | {sum(item.get('resultStatus') == 'complete' for item in recorded)} | {group_gaps} |")
    lines.append("")
    coverage = coverage_summary(run)
    lines += ["## Coverage statement", "", "| Group | Status |", "| --- | --- |"]
    lines += [f"| {safe_text(group, 40)} | {status.replace('_', ' ')} |" for group, status in coverage["groups"].items()]
    lines.append("")
    if coverage["partial"]:
        lines += ["**This is a partial pass.** Groups that are not selected, not run, or only partly covered are not evidence of a clean host.", ""]
    relationship_table, relationship_chart = relationship_graph(scanners, skipped, selected)
    lines += relationship_table + relationship_chart
    lines += ["## Scope and methodology", "", "| Item | Recorded value |", "| --- | --- |", f"| Target directory | {safe_text(root, 512)} |", f"| Mode | {safe_text(run.get('mode', '—'), 40)} |", f"| Selected groups | {safe_text(selected_groups, 300)} |", "| Execution | Allowlisted commands, consent-gated and read-only |", "| Exploitation | Not performed |", "| Remediation | Not performed |", ""]
    lines += ["## Evidence and attachments", "", "| Artifact | Status |", "| --- | --- |", "| Normalized scanner records | Included in the private lifecycle state |", "| Finding IDs and scanner status | Included above for traceability |", "| Raw logs and packet captures | Not embedded in the report; capture tools may create temporary files |", "| Screenshots / video | Not captured by this workflow |", ""]
    priority_classes = {"true_positive", "needs_review"}
    priority_indices = [
        index for index, finding in enumerate(findings)
        if str(finding.get("severity", "review")).lower() in {"critical", "high"}
        or str(notes.get(index, {}).get("classification", "")).lower() in priority_classes
        or str(agent_notes.get(index, {}).get("classification", "")).lower() in priority_classes
    ]
    priority_indices = sorted(set(priority_indices), key=lambda index: (0 if str(findings[index].get("severity", "review")).lower() == "critical" else 1, index))
    detailed_indices = priority_indices[:50]
    lines += ["## Detailed findings", "", "Показаны приоритетные находки: critical/high и оценки AI/reviewer `true_positive` или `needs_review`. Полный список остаётся в таблице выше.", ""]
    if len(priority_indices) > len(detailed_indices):
        lines.append(f"Подробности ограничены первыми {len(detailed_indices)} находками; ещё {len(priority_indices) - len(detailed_indices)} доступны через их Evidence ID и `system_read_run`.")
        lines.append("")
    if not detailed_indices:
        lines += ["Нет приоритетных находок для подробного разбора.", ""]
    for index in detailed_indices:
        finding = findings[index]
        note = notes.get(index)
        agent_note = agent_notes.get(index)
        scanner = next((item for item in scanners if item.get('adapter') == finding.get('adapter')), {})
        command = (scanner.get('command') or {}).get('argv') if isinstance(scanner.get('command'), dict) else []
        finding_id = finding.get('findingId') or 'not assigned'
        rule_id = finding.get('ruleId') or finding.get('id') or 'not recorded'
        result_id = scanner.get('resultId') or 'not recorded'
        lines += [f"### {index + 1}. {safe_text(finding_title(finding))}", "", "| Field | Value |", "| --- | --- |", f"| Summary | {safe_text(finding_title(finding), 1000)} |", f"| Scanner | {safe_text(finding.get('adapter', 'unknown'), 80)} |", f"| Severity | {safe_text(finding.get('severity', 'review'), 40)} |", f"| Evidence location / package | {safe_text(finding_location_or_library(finding), 512)} |", f"| Rule / advisory ID | {safe_text(rule_id, 160)} |", f"| CVSS | Not calculated by the adapter |", f"| Evidence ID | `{markdown_code(finding_id, 80)}` |", f"| Scanner result ID | `{markdown_code(result_id, 80)}` |", ""]
        lines += ["**Observed evidence:** the normalized scanner record contains this finding. Raw scanner output is not reproduced here; use the saved lifecycle evidence for the exact bounded record.", ""]
        if command:
            lines += [f"**Verification step:** rerun the recorded `{safe_text(finding.get('adapter', 'unknown'), 80)}` adapter only after a new lifecycle approval; the exact previewed argv is retained in the lifecycle, not reconstructed by the report.", ""]
        lines += ["**Potential impact:** the scanner identifies a condition to review; exploitability and business impact were not established by this read-only assessment.", ""]
        if finding.get("installedVersion"):
            lines.append(f"**Installed version:** {safe_text(finding.get('installedVersion'), 160)}  ")
        if finding.get("fixedVersion"):
            lines.append(f"**Fixed version:** {safe_text(finding.get('fixedVersion'), 160)}  ")
            lines.append(f"**Mitigation:** review the distribution/vendor advisory and update to `{markdown_code(finding.get('fixedVersion'), 160)}` through the normal change process; this workflow does not modify the host.")
        else:
            lines.append("**Mitigation:** validate the finding with the service/package owner and apply vendor hardening guidance if confirmed; this workflow does not modify the host.")
        lines.append("")
        if note:
            lines += [f"**AI assessment:** {safe_text(note.get('classification', 'needs_review'), 40)} (verdict: {safe_text(note.get('verdict', 'needs_validation'), 40)}{', severity: ' + safe_text(note['severity'], 40) if note.get('severity') else ''}; confidence: {note.get('confidence', 'not provided')})  ", f"**Why it matters:** {safe_text(note.get('note', 'No detailed note recorded.'), 2000)}", ""]
        if agent_note:
            lines += [f"**Independent review:** {safe_text(agent_note.get('classification', 'needs_review'), 40)} (confidence: {safe_text(agent_note.get('confidence', 'not provided'), 40)})  ", f"**Reviewer note:** {safe_text(agent_note.get('note', 'No detailed note recorded.'), 2000)}", ""]
        if not note and not agent_note:
            lines += ["**Next step:** verify this host observation with a separate read-only check before treating it as malicious or benign.", ""]
    if incomplete or failed or skipped:
        lines += ["## Coverage gaps", ""]
        gaps = [(item, False) for item in incomplete + failed] + [(item, True) for item in skipped]
        for group in list(SCAN_GROUPS) + ["other"]:
            group_gaps = [(item, is_skipped) for item, is_skipped in gaps if (adapter_group(item["adapter"]) if item.get("adapter") in ADAPTERS else "other") == group]
            if not group_gaps:
                continue
            lines += [f"### {safe_text(SCAN_GROUPS[group]['label'] if group in SCAN_GROUPS else 'Other', 120)}", ""]
            for item, is_skipped in group_gaps:
                detail = item.get('reason', 'not run') if is_skipped else scanner_recovery(item)
                status = 'skipped' if is_skipped else item.get('resultStatus', 'unknown')
                lines.append(f"- **{safe_text(item.get('adapter', 'unknown'), 80)}:** {safe_text(status, 40)}; {safe_text(detail, 1200)}")
            lines.append("")
        lines.append("")
    lines += ["## Scan coverage", "", "| Scanner | Result | Findings | Observations | Access |", "| --- | --- | --- | --- | --- |"]
    for item in scanners:
        counts = item.get("counts") or {}
        access = "active network" if item.get("requiresActiveNetwork") else "network database" if item.get("requiresNetwork") else "traffic capture" if item.get("requiresTrafficCapture") else "local service probe" if item.get("requiresServiceProbe") else "local"
        lines.append(f"| {safe_text(item.get('adapter', 'unknown'), 80)} | {safe_text(item.get('resultStatus', 'unknown'), 40)} | {counts.get('findings', len(item.get('findings', [])))} | {counts.get('observations', len(item.get('observations', [])))} | {access} |")
    if not scanners:
        lines.append("| No scanner was run | not executed | 0 | 0 | local |")
    observations = [observation for scanner in scanners for observation in scanner.get("observations", []) if isinstance(observation, str)]
    if observations:
        lines += ["## Security-relevant observations", "", "These items are inventory or telemetry, not findings by themselves.", ""]
        lines += [f"- {safe_text(observation)}" for observation in observations[:200]]
        lines.append("")
    lines += ["", "## Scope and consent", "", "| Permission | Granted |", "| --- | --- |"]
    for key, value in sorted(run.get("consent", {}).items()):
        lines.append(f"| {safe_text(key, 80)} | {'yes' if value is True else 'no'} |")
    lines.append("")
    if run.get("hostAiTriage") or run.get("agentReview"):
        lines += ["## AI conclusions summary", "", "Подробные комментарии показаны только в приоритетных находках; эта секция содержит только агрегированные количества.", ""]
        lines += assessment_summary("Host AI triage (advisory)", run.get("hostAiTriage"))
        lines += assessment_summary("Independent agent review (advisory)", run.get("agentReview"))
    lines += ["## Sources and manual verification", "", "| Source | Identifier | How to inspect |", "| --- | --- | --- |", f"| Lifecycle evidence | `{markdown_code(lifecycle_id or 'not available', 80)}` | Call `system_read_run` with this report directory and lifecycle ID; use the returned scanner result and finding IDs. |", "| Scanner previews and results | adapter + scanner result ID | Compare the recorded preview with the completed result; do not reconstruct output from the chat transcript. |", "| Finding evidence | 12-character ID prefix in the overview; full ID in priority details | Locate the exact finding in the saved lifecycle result. |", "| Rule/advisory | rule or advisory ID shown above | Check the vendor or distribution advisory database yourself; no external verdict is implied by this report. |", "| Raw logs / PCAP | not stored | This workflow withholds raw sensitive output and never writes packet captures. |", ""]
    lines += ["## Report details", "", "| Report ID | Generated | AI analysis | Independent review |", "| --- | --- | --- | --- |", f"| {report_id} | {generated} | {'included' if run.get('hostAiTriage') else 'not requested'} | {'included' if run.get('agentReview') else 'not requested'} |", ""]
    return "\n".join(lines)


def assessed_verdict(note: dict[str, Any] | None) -> str | None:
    if not isinstance(note, dict):
        return None
    raw = note.get("verdict", note.get("classification"))
    return VERDICT_ALIASES.get(raw, raw) if VERDICT_ALIASES.get(raw, raw) in VERDICTS else None

def build_findings_document(run: dict[str, Any], report_id: str, prior: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """Machine-readable verdicts. Prose in result.md never changes these records."""
    findings = [f for scanner in run.get("scannerResults", []) for f in scanner.get("findings", []) if isinstance(f, dict)]
    host = {n["findingIndex"]: n for n in (run.get("hostAiTriage") or {}).get("findingNotes", []) if isinstance(n, dict) and isinstance(n.get("findingIndex"), int)}
    agent = {n["findingIndex"]: n for n in (run.get("agentReview") or {}).get("findingNotes", []) if isinstance(n, dict) and isinstance(n.get("findingIndex"), int)}
    records = []
    for index, finding in enumerate(findings):
        final = agent.get(index) or host.get(index)
        verdict = assessed_verdict(final)
        record: dict[str, Any] = {
            "fingerprint": finding.get("fingerprint") or finding_fingerprint(finding),
            "findingId": finding.get("findingId"),
            "adapter": finding.get("adapter"),
            "title": finding_title(finding),
            "location": finding_location_or_library(finding),
            "scannerSeverity": finding.get("severity", "review"),
            "verdict": verdict or "unassessed",
            "verdictSource": "agent_review" if index in agent and verdict else "host_ai_triage" if index in host and verdict else None,
        }
        for key in ("severity", "evidenceQuote", "blocker", "validationPlan", "reason"):
            if final and verdict and key in final:
                record[key] = final[key]
        earlier = (prior or {}).get(record["fingerprint"])
        if earlier:
            record["priorVerdict"] = earlier
            # Only an identical fingerprint is suppressed, and only a prior rejected verdict counts.
            if earlier.get("verdict") == "rejected" and record["verdict"] == "unassessed":
                record["suppressedByPrior"] = True
        if index in host and index in agent and assessed_verdict(host[index]) != assessed_verdict(agent[index]):
            record["disagreement"] = {"hostAi": assessed_verdict(host[index]), "agentReview": assessed_verdict(agent[index])}
        records.append(record)
    return {"schemaVersion": 1, "reportId": report_id, "startedAt": run.get("startedAt"), "mode": run.get("mode"), "scopeGroups": run.get("scopeGroups", list(SCAN_GROUPS)), "findings": sorted(records, key=lambda r: r["fingerprint"]), "coverage": coverage_summary(run)}

def coverage_summary(run: dict[str, Any]) -> dict[str, Any]:
    scanners = run.get("scannerResults", [])
    skipped = run.get("skippedScanners", [])
    selected = run.get("scopeGroups", list(SCAN_GROUPS))
    groups = {}
    for group, metadata in SCAN_GROUPS.items():
        planned = [ident for ident, spec in ADAPTERS.items() if spec.get("category") in metadata["categories"]]
        recorded = [item for item in scanners if item.get("adapter") in planned]
        if group not in selected:
            status = "not_selected"
        elif any(item.get("resultStatus") == "complete" for item in recorded) and not any(item.get("resultStatus") in {"incomplete", "failed"} for item in recorded) and not any(item.get("adapter") in planned for item in skipped):
            status = "covered"
        elif recorded or any(item.get("adapter") in planned for item in skipped):
            status = "partial"
        else:
            status = "not_run"
        groups[group] = status
    complete = all(status == "covered" for status in groups.values())
    return {"groups": groups, "partial": not complete}

def prior_verdicts(root: Path) -> dict[str, dict[str, Any]]:
    """Latest recorded verdict per fingerprint from earlier findings.json files (read-only)."""
    base = root / ".mnogovid" / "system-scanner"
    latest: dict[str, dict[str, Any]] = {}
    if not base.is_dir() or base.is_symlink():
        return latest
    for child in sorted((c for c in base.iterdir() if c.name.isdigit() and c.is_dir() and not c.is_symlink()), key=lambda c: int(c.name)):
        path = child / "findings.json"
        try:
            document = json.loads(read_regular_file(path, MAX_REPORT))
        except (OSError, ValueError):
            continue
        for record in document.get("findings", []) if isinstance(document, dict) else []:
            if isinstance(record, dict) and isinstance(record.get("fingerprint"), str) and record.get("verdict") in VERDICTS:
                latest[record["fingerprint"]] = {"verdict": record["verdict"], "reportId": child.name, **({"reason": record["reason"]} if record.get("reason") else {})}
    return latest

def write_report(root: Path, run: dict[str, Any], lifecycle_id: str | None = None) -> dict[str, Any]:
    report_id = str(time.time_ns())
    destination_root = run_directory(root, report_id, create=True)
    destination = destination_root / "result.md"
    document = render_report(root, run, report_id, lifecycle_id)
    if len(document.encode('utf-8')) > MAX_REPORT:
        raise ValueError('Report exceeds 16 MiB; lifecycle retained, no truncated report written')
    truncated = False
    findings_path = destination_root / "findings.json"
    findings_document = safe_json(build_findings_document(run, report_id, prior_verdicts(root))) + "\n"
    atomic_write(destination, document, replace=False)
    atomic_write(findings_path, findings_document, replace=False)
    return {"reportId": report_id, "path": str(destination), "findingsPath": str(findings_path), "redacted": True, "truncated": truncated}


def validate_ssh_alias(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 255:
        raise ValueError("sshAlias must be a configured alias or an explicit SSH target")
    # An explicit user@host target is self-contained and must not require
    # reading ~/.ssh/config. Strict host-key checking remains enabled below.
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}@[A-Za-z0-9][A-Za-z0-9_.-]{0,191}(?::[0-9]{1,5})?", value) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}@\[[0-9A-Fa-f:]{2,45}\](?::[0-9]{1,5})?", value):
        _, port = ssh_target_parts(value)
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("SSH port must be between 1 and 65535")
        return value
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value):
        raise ValueError("sshAlias must be a configured alias or an explicit user@host SSH target")
    config = Path.home() / ".ssh" / "config"
    try:
        info = os.lstat(config)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError("~/.ssh/config must be a regular file when using remote scanning")
        if not _is_posix_private(info):
            raise ValueError("~/.ssh/config must be private and owned by this user")
        text = read_regular_file(config, MAX_OUTPUT)
    except FileNotFoundError as exc:
        raise ValueError("remote scanning requires an explicit Host alias in ~/.ssh/config") from exc
    aliases = set()
    for line in text.splitlines():
        match = re.match(r"^\s*Host\s+(.+?)\s*(?:#.*)?$", line, re.I)
        if not match: continue
        for candidate in match.group(1).split():
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", candidate): aliases.add(candidate)
    if value not in aliases:
        raise ValueError("sshAlias must be an exact Host alias declared directly in ~/.ssh/config")
    return value


def ssh_target_parts(target: str) -> tuple[str, int | None]:
    if "@" not in target:
        return target, None
    user, host = target.rsplit("@", 1)
    if host.startswith("["):
        closing = host.find("]")
        if closing != -1 and host[closing + 1:].startswith(":"):
            return f"{user}@{host[:closing + 1]}", int(host[closing + 2:])
    if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
        bare, port = host.rsplit(":", 1)
        return f"{user}@{bare}", int(port)
    return target, None


def validate_identity_file(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("identityFile must be a local private-key path")
    path = Path(value).expanduser()
    if not path.is_absolute() or path.is_symlink():
        raise ValueError("identityFile must be an absolute, non-symlinked local path")
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or not _is_posix_private(info, 0o077):
        raise ValueError("identityFile must be a regular file owned by this user with mode 0600 or stricter")
    return str(path)


def ssh_argv(alias: str, remote_args: list[str], identity_file: str | None = None) -> list[str]:
    target, port = ssh_target_parts(alias)
    options = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "StrictHostKeyChecking=yes"]
    if "@" in alias:
        options += ["-F", "/dev/null"]
    if port is not None:
        options += ["-p", str(port)]
    if identity_file:
        options += ["-i", identity_file, "-o", "IdentitiesOnly=yes"]
    return [*options, target, " ".join(shlex.quote(arg) for arg in remote_args)]


def ssh_run(alias: str, remote_args: list[str], *, input_text: str | None = None, timeout: int = 30, identity_file: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(ssh_argv(alias, remote_args, identity_file), input=input_text, capture_output=True, text=True, timeout=timeout, check=False)


def remote_probe(alias: str, identity_file: str | None = None) -> dict[str, Any]:
    python_path = None
    attempts: list[str] = []
    for candidate in ("/usr/bin/python3", "/usr/local/bin/python3", "python3", "python"):
        if candidate.startswith("/"):
            path = candidate
        else:
            located = ssh_run(alias, ["sh", "-lc", f"PATH=\"$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin:$PATH\"; export PATH; command -v {shlex.quote(candidate)}"], timeout=30, identity_file=identity_file)
            if located.returncode != 0 or not located.stdout.strip():
                attempts.append(f"{candidate}: command not found ({bounded_text(located.stderr, 120)})")
                continue
            path = located.stdout.strip().splitlines()[-1]
        if not re.fullmatch(r"/[A-Za-z0-9_./+-]+", path):
            attempts.append(f"{candidate}: invalid path returned")
            continue
        version = ssh_run(alias, [path, "-c", "import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)"], timeout=30, identity_file=identity_file)
        if version.returncode == 0:
            python_path = path
            break
        attempts.append(f"{candidate} ({path}): not Python 3 ({bounded_text(version.stderr or version.stdout, 120)})")
    if not python_path:
        raise ValueError("remote alias connected, but no Python 3 executable was usable: " + "; ".join(attempts))
    probe_code = "import json, os; root=os.path.expanduser('" + REMOTE_RUNNER_DIR + "'); print(json.dumps({'home':os.path.expanduser('~'),'runnerPath':os.path.join(root,'system_mcp.py'),'versionPath':os.path.join(root,'version'),'runnerExists':os.path.isfile(os.path.join(root,'system_mcp.py')),'version':open(os.path.join(root,'version')).read().strip() if os.path.isfile(os.path.join(root,'version')) else None}))"
    result = ssh_run(alias, [python_path, "-c", probe_code], timeout=30, identity_file=identity_file)
    if result.returncode != 0:
        raise ValueError("remote runner probe failed: " + bounded_text(result.stderr or result.stdout, 500))
    try:
        status = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError("remote runner probe returned invalid JSON") from exc
    return {"sshAlias": alias, "pythonPath": python_path, **status}


def deploy_remote_runner(alias: str, python_path: str, identity_file: str | None = None) -> None:
    source = Path(__file__).read_text(encoding="utf-8")
    version = REMOTE_RUNNER_RELEASE
    payload = base64.b64encode(json.dumps({"script": source, "version": version}).encode()).decode()
    deploy_code = "import base64,json,os,pathlib,sys,tempfile; data=json.loads(base64.b64decode(sys.stdin.buffer.read())); root=pathlib.Path(os.path.expanduser('" + REMOTE_RUNNER_DIR + "')); root.mkdir(parents=True,exist_ok=True); os.chmod(root,0o700); tmp=root/'system_mcp.py.tmp'; tmp.write_text(data['script'],encoding='utf-8'); os.chmod(tmp,0o600); os.replace(tmp,root/'system_mcp.py'); (root/'version').write_text(data['version']+'\\n',encoding='utf-8'); os.chmod(root/'version',0o600)"
    result = ssh_run(alias, [python_path, "-c", deploy_code], input_text=payload, timeout=60, identity_file=identity_file)
    if result.returncode != 0:
        raise ValueError("remote runner deployment failed: " + bounded_text(result.stderr or result.stdout, 500))


def remote_deployment_ticket(alias: str, approved: Any, identity_file: str | None = None) -> dict[str, Any]:
    if approved is not True:
        raise ValueError("remote runner deployment requires approveDeployment=true after explicit user approval")
    status = remote_probe(alias, identity_file)
    deployment_id = secrets.token_hex(16)
    REMOTE_DEPLOYMENTS[deployment_id] = {"sshAlias": alias, "pythonPath": status["pythonPath"], "identityFile": identity_file, "expiresAt": time.time() + 600}
    return {"deploymentId": deployment_id, "sshAlias": alias, "runnerExists": status["runnerExists"], "expiresInSeconds": 600, "remoteHome": status["home"]}


def consume_remote_deployment(alias: str, deployment_id: Any) -> dict[str, Any]:
    if not isinstance(deployment_id, str): raise ValueError("deploymentId must be a string")
    ticket = REMOTE_DEPLOYMENTS.pop(deployment_id, None)
    if not ticket or ticket["sshAlias"] != alias or ticket["expiresAt"] < time.time():
        raise ValueError("deployment ticket is missing, expired, or belongs to another SSH alias")
    if ticket.get("identityFile"):
        deploy_remote_runner(alias, ticket["pythonPath"], ticket["identityFile"])
        status = remote_probe(alias, ticket["identityFile"])
    else:
        deploy_remote_runner(alias, ticket["pythonPath"])
        status = remote_probe(alias)
    return {**status, "deployment": "updated"}


def mirror_remote_report(response: dict[str, Any], local_report_directory: Any) -> dict[str, Any]:
    result = response.get("result") if isinstance(response, dict) else None
    if not isinstance(result, dict):
        return response.get("result", {}) if isinstance(response, dict) else {}
    blocks = result.get("content")
    if result.get("isError") is True or not isinstance(blocks, list) or not blocks:
        return result
    text = blocks[0].get("text") if isinstance(blocks[0], dict) else None
    if not isinstance(text, str):
        return result
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return result
    report_text = payload.pop("reportText", None)
    findings_text = payload.pop("findingsText", None)
    report_id = payload.get("reportId")
    if not isinstance(report_text, str) or not isinstance(report_id, str) or not report_id.isdigit():
        return result
    local_root = report_directory(local_report_directory if isinstance(local_report_directory, str) else os.getcwd())
    local_dir = run_directory(local_root, report_id, create=True)
    destination = local_dir / "result.md"
    if len(report_text.encode('utf-8')) > MAX_REPORT:
        raise ValueError('Remote report exceeds local report size limit')
    if destination.exists():
        if read_regular_file(destination, MAX_REPORT) != report_text:
            raise ValueError('Existing local report differs; refusing overwrite')
    else:
        atomic_write(destination, report_text, replace=False)
    payload["remotePath"] = payload.get("path")
    payload["path"] = str(destination)
    if isinstance(findings_text, str):
        if len(findings_text.encode('utf-8')) > MAX_REPORT:
            raise ValueError('Remote findings document exceeds local report size limit')
        findings_dest = local_dir / "findings.json"
        if findings_dest.exists():
            if read_regular_file(findings_dest, MAX_REPORT) != findings_text:
                raise ValueError('Existing local findings.json differs; refusing overwrite')
        else:
            atomic_write(findings_dest, findings_text, replace=False)
        payload["remoteFindingsPath"] = payload.get("findingsPath")
        payload["findingsPath"] = str(findings_dest)
    payload["storedLocally"] = True
    result["content"] = [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]
    return result


def remote_call(alias: str, operation: str, arguments: dict[str, Any], local_report_directory: Any = None, identity_file: str | None = None) -> dict[str, Any]:
    if operation not in {"system_read_run", "system_prior_runs", "system_bootstrap", "system_doctor", "system_plan", "system_virtual_run", "system_run", "system_poll_job", "system_record_job", "system_ingest", "system_start_run", "system_record_run", "system_finalize_run", "system_ai_triage_payload", "system_advisory_lookup"}:
        raise ValueError("remote operation is not allowlisted")
    if not isinstance(arguments, dict):
        raise ValueError("remote operation arguments must be an object")
    status = remote_probe(alias, identity_file)
    if not status.get("runnerExists") or status.get("version") != REMOTE_RUNNER_RELEASE:
        raise ValueError("remote runner is missing or outdated; obtain a one-time deployment ticket and call system_remote_deploy_runner after explicit deployment consent")
    launcher = "import os,runpy; runpy.run_path(os.path.expanduser('" + REMOTE_RUNNER_SCRIPT + "'),run_name='__main__')"
    request_arguments = dict(arguments)
    if operation == "system_finalize_run":
        request_arguments["includeReportText"] = True
    request = json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":operation,"arguments":request_arguments}}) + "\n"
    result = ssh_run(alias, [status["pythonPath"], "-c", launcher], input_text=request, timeout=REMOTE_TIMEOUT, identity_file=identity_file)
    if result.returncode != 0:
        raise ValueError("remote MCP call failed: " + bounded_text(result.stderr or result.stdout, 500))
    try:
        response = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError("remote MCP returned invalid JSON-RPC") from exc
    if "error" in response:
        raise ValueError("remote MCP protocol error: " + bounded_text(response["error"].get("message", "unknown"), 500))
    if operation == "system_finalize_run":
        return mirror_remote_report(response, local_report_directory)
    return response.get("result", {})


def content(value: Any, error: bool = False) -> dict[str, Any]:
    return {"isError": error, "content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}]}


def call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    # Remote bridge processes share state files: serialize their local dispatch.
    if name.startswith('system_remote_') or 'reportDirectory' not in args:
        return dispatch(name, args)
    try:
        root = report_directory(args['reportDirectory'])
        directory = root / '.mnogovid'
        ensure_private_directory(directory)
        fd = os.open(directory / 'system-scanner.lock', os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(fd, 'r+') as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or not _is_posix_private(info, 0o077):
                raise ValueError('Unsafe lifecycle lock file')
            if fcntl is not None:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            RUNS.clear()
            if name in {'system_run', 'system_record_run', 'system_record_job'} and args.get('runId'):
                if started_run(root, args['runId']).get('finalizedReport'):
                    raise ValueError('Lifecycle is finalized; saved evidence is read-only')
            return dispatch(name, args)
    except (ValueError, OSError) as exc:
        return content({'error': str(exc)}, True)


def dispatch(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "system_catalog":
            return content({"adapters": [{"id": key, "category": value["category"], "executable": value["exe"], "requiresRoot": value.get("requiresRoot", False), "requiresNetwork": value.get("network", False), "requiresActiveNetwork": value.get("active", False), "requiresTrafficCapture": value.get("traffic", False), "requiresServiceProbe": value.get("serviceProbe", False)} for key, value in ADAPTERS.items()], "safety": "No remediation, installations, arbitrary commands, PCAP files, or unapproved root/network/service probes. Sensitive service and Docker output is normalized before it is returned."})
        if name == 'system_prior_runs':
            root = report_directory(args.get('reportDirectory'))
            prior = prior_verdicts(root)
            fingerprints = args.get('fingerprints')
            if fingerprints is not None:
                if not isinstance(fingerprints, list) or any(not isinstance(item, str) for item in fingerprints):
                    raise ValueError('fingerprints must be an array of strings')
                wanted = set(fingerprints)
                prior = {key: value for key, value in prior.items() if key in wanted}
            return content({'priorCount': len(prior), 'prior': dict(list(prior.items())[:500]), 'rule': 'A prior rejected verdict suppresses only the identical fingerprint; needs_validation and confirmed never suppress current work.'})
        if name == 'system_read_run':
            root = report_directory(args.get('reportDirectory'))
            run = started_run(root, args.get('runId'))
            offset = args.get('scannerOffset', 0)
            if type(offset) is not int or not 0 <= offset <= len(run['scannerResults']):
                raise ValueError('scannerOffset is outside saved results')
            return content(redact({'runId': args['runId'], 'scannerCount': len(run['scannerResults']), 'scannerOffset': offset, 'nextOffset': offset + 1 if offset + 1 < len(run['scannerResults']) else None, 'scannerResults': run['scannerResults'][offset:offset + 1], 'skippedScanners': run['skippedScanners'], 'scopeGroups': run.get('scopeGroups', []), 'findingCount': sum(len(s.get('findings', [])) for s in run['scannerResults'])}))
        if name == "system_remote_prepare":
            if args.get("approveConnection") is not True:
                raise ValueError("remote connection approval is required before SSH/config inspection")
            alias = validate_ssh_alias(args.get("sshAlias"))
            identity_file = validate_identity_file(args.get("identityFile"))
            return content({**remote_probe(alias, identity_file), "expectedVersion": REMOTE_RUNNER_RELEASE, "deployment": "not_requested", "identityFile": identity_file or "ssh-config/agent"})
        if name == "system_remote_authorize_deploy":
            alias = validate_ssh_alias(args.get("sshAlias"))
            identity_file = validate_identity_file(args.get("identityFile"))
            return content(remote_deployment_ticket(alias, args.get("approveDeployment"), identity_file))
        if name == "system_remote_deploy_runner":
            alias = validate_ssh_alias(args.get("sshAlias"))
            return content(consume_remote_deployment(alias, args.get("deploymentId")))
        if name == "system_remote_call":
            alias = validate_ssh_alias(args.get("sshAlias"))
            identity_file = validate_identity_file(args.get("identityFile"))
            return remote_call(alias, args.get("operation"), args.get("arguments"), args.get("localReportDirectory"), identity_file)
        if name in ("system_doctor", "system_plan"):
            root = report_directory(args.get("reportDirectory")); data = plan(root)
            if name == "system_doctor":
                data["missingExecutables"] = [item["executable"] for item in data["runs"] if not item["available"]]
            return content(data)
        if name == "system_bootstrap":
            root = report_directory(args.get("reportDirectory"))
            return content(bootstrap(root, args.get("createProfile", False), args.get("flag")))
        if name == "system_virtual_run":
            root = report_directory(args.get("reportDirectory"))
            return content(run_one(root, args, True))
        if name == "system_run":
            root = report_directory(args.get("reportDirectory")); run = started_run(root, args.get("runId"))
            preview = run_one(root, args, True)
            if adapter_group(preview["adapter"]) not in run.get("scopeGroups", list(SCAN_GROUPS)):
                raise ValueError(f"scan group '{adapter_group(preview['adapter'])}' was not selected for this lifecycle")
            if preview["requiresNetwork"] and not run["consent"].get("network", False):
                raise ValueError("network consent was not recorded for this lifecycle")
            if preview["requiresRoot"] and not run["consent"].get("rootPrivileges", False):
                raise ValueError("root-privilege consent was not recorded for this lifecycle")
            if preview["requiresActiveNetwork"] and not run["consent"].get("activeNetwork", False):
                raise ValueError("active network consent was not recorded for this lifecycle")
            if preview["requiresTrafficCapture"] and not run["consent"].get("trafficCapture", False):
                raise ValueError("traffic-capture consent was not recorded for this lifecycle")
            if preview["requiresServiceProbe"] and not run["consent"].get("serviceProbe", False):
                raise ValueError("local service-probe consent was not recorded for this lifecycle")
            if not any(item.get("adapter") == preview["adapter"] and item.get("command", {}).get("argv") == preview["command"]["argv"] for item in run["virtualCommands"]):
                raise ValueError("record an identical system_virtual_run preview in this lifecycle before executing")
            fingerprint = json.dumps(preview["command"]["argv"], ensure_ascii=False, separators=(",", ":"))
            executions = run.setdefault("executions", {})
            previous = executions.get(fingerprint)
            if isinstance(previous, dict):
                if isinstance(previous.get("jobId"), str):
                    return content(poll_job(root, previous["jobId"]))
                if isinstance(previous.get("result"), dict):
                    return content(previous["result"])
            orphan = existing_job(root, str(args.get("runId")), preview["adapter"], preview["command"]["argv"])
            if orphan:
                executions[fingerprint] = {"jobId": orphan}
                save_run(root, str(args.get("runId")), run)
                return content(poll_job(root, orphan))
            execution_args = {**args, "_trustedAi": bool(run["consent"].get("trustedAi", False))}
            result = start_job(root, execution_args)
            if result.get("resultStatus") == "running" and isinstance(result.get("jobId"), str):
                executions[fingerprint] = {"jobId": result["jobId"]}
            else:
                executions[fingerprint] = {"result": result}
                store_scanner(run, result)
            save_run(root, str(args.get("runId")), run)
            return content(result)
        if name == "system_poll_job":
            root = report_directory(args.get("reportDirectory"))
            return content(wait_for_job(root, args.get("jobId"), args.get("waitSeconds", 5)))
        if name == "system_record_job":
            root = report_directory(args.get("reportDirectory"))
            return content(record_job(root, args.get("runId"), args.get("jobId"), args.get("waitSeconds", 5)))
        if name == "system_ingest":
            root = report_directory(args.get("reportDirectory"))
            report = private_input_report(root, args.get("report"))
            report_format = args.get("format")
            if report_format not in ("json", "sarif"):
                raise ValueError("format must be json or sarif")
            raw = json.loads(read_regular_file(report, MAX_OUTPUT))
            findings = parse_ingested_report(raw, args.get("adapter") if isinstance(args.get("adapter"), str) else None)
            return content({"sourcePath": str(report), "format": report_format, "reportOnly": True, "findings": redact(findings), "counts": {"findings": len(findings)}})
        if name == "system_start_run":
            root = report_directory(args.get("reportDirectory")); mode = args.get("mode"); consent = args.get("consent")
            if mode not in ("scan", "scan-ai", "scan-agent"):
                raise ValueError("mode and consent are required")
            flag = profile_flag(root)
            consent = normalize_consent(consent)
            scope_groups = normalize_scope(args.get("scopeGroups"))
            lock = acquire_lifecycle_lock(root)
            try:
                existing = existing_lifecycle(root, mode, consent, scope_groups)
                if existing:
                    run_id, existing_run = existing
                    if existing_run.get("flag") != flag:
                        raise ValueError("unfinished lifecycle was created with a different initialization flag; use a new report directory")
                    return content({"runId": run_id, "statePath": str(state_path(root, run_id)), "scopeGroups": scope_groups, "flag": flag, "processStarted": False, "reportWritten": False, "resumed": True})
                run_id = str(time.time_ns())
                run = {"reportDirectory": str(root), "mode": mode, "flag": flag, "scopeGroups": scope_groups, "consent": consent, "startedAt": datetime.now(timezone.utc).replace(microsecond=0).isoformat(), "scannerResults": [], "virtualCommands": [], "skippedScanners": [], "executions": {}, "hostAiTriage": None, "agentReview": None}
                RUNS[run_id] = run; save_run(root, run_id, run)
                return content({"runId": run_id, "statePath": str(state_path(root, run_id)), "scopeGroups": scope_groups, "flag": flag, "processStarted": False, "reportWritten": False})
            finally:
                lock.unlink(missing_ok=True)
        if name == "system_record_run":
            root = report_directory(args.get("reportDirectory")); run_id = args.get("runId"); run = started_run(root, run_id)
            kind, entry = args.get("kind"), args.get("entry")
            if kind not in ("scanner", "preview", "skipped", "host_ai_triage", "agent_review") or not isinstance(entry, dict):
                raise ValueError("kind and entry are required")
            finding_count = sum(len(item.get("findings", [])) for item in run["scannerResults"])
            if kind in ('host_ai_triage', 'agent_review'):
                reconcile_results(root, str(run_id), run)
                normalized = normalize_assessment(run, kind, entry)
            elif kind == 'scanner':
                candidates = [e['result'] for e in run.get('executions', {}).values() if 'result' in e]
                for e in run.get('executions', {}).values():
                    if 'jobId' in e:
                        candidates.append(poll_job(root, e['jobId']))
                if candidates:
                    supplied = normalize_entry(kind, entry, finding_count)
                    if not any(r.get('resultStatus') != 'running' and normalize_entry(kind, r, finding_count) == supplied for r in candidates):
                        raise ValueError('Scanner evidence does not match saved execution; use system_record_job/system_read_run')
                    normalized, duplicate = store_scanner(run, entry)
                    save_run(root, str(run_id), run)
                    return content({'runId': run_id, 'recorded': kind, 'duplicate': duplicate})
                raise ValueError('No saved execution matches this evidence; run the approved scanner through MCP')
            elif kind == 'preview':
                normalized = normalize_entry(kind, entry, finding_count)
                group = adapter_group(normalized['adapter'])
                if group not in run.get('scopeGroups', list(SCAN_GROUPS)):
                    raise ValueError(f"scan group '{group}' was not selected for this lifecycle")
            else:
                normalized = normalize_entry(kind, entry, finding_count)
            if kind in ('host_ai_triage', 'agent_review'):
                assessment_key = 'hostAiTriage' if kind == 'host_ai_triage' else 'agentReview'
                previous = run.get(assessment_key) or {"findingNotes": []}
                by_index = {item["findingIndex"]: item for item in previous.get("findingNotes", []) if isinstance(item, dict) and isinstance(item.get("findingIndex"), int)}
                for item in normalized["findingNotes"]: by_index[item["findingIndex"]] = item
                run[assessment_key] = {"findingNotes": [by_index[index] for index in sorted(by_index)]}
            else:
                key = {"scanner": "scannerResults", "preview": "virtualCommands", "skipped": "skippedScanners"}[kind]
                if duplicate_record(run[key], kind, normalized):
                    return content({"runId": run_id, "recorded": kind, "duplicate": True})
                run[key].append(normalized)
            save_run(root, str(run_id), run)
            return content({"runId": run_id, "recorded": kind})
        if name == "system_finalize_run":
            root = report_directory(args.get("reportDirectory")); run_id = args.get("runId"); run = started_run(root, run_id)
            if run.get('finalizedReport'):
                report_path = Path(run['finalizedReport'])
                findings_path = report_path.parent / 'findings.json'
                result = {'runId': run_id, 'path': run['finalizedReport'], 'findingsPath': str(findings_path), 'reportId': report_path.parent.name, 'finalized': True, 'truncated': False, 'redacted': True}
                if args.get('includeReportText') is True:
                    result['reportText'] = read_regular_file(report_path, MAX_REPORT)
                    if findings_path.is_file():
                        result['findingsText'] = read_regular_file(findings_path, MAX_REPORT)
                return content(result)
            reconcile_results(root, str(run_id), run)
            finding_count = sum(len(item.get("findings", [])) for item in run["scannerResults"])
            if args.get("hostAiTriage") is not None:
                if not isinstance(args["hostAiTriage"], dict): raise ValueError("hostAiTriage must be an object")
                run["hostAiTriage"] = normalize_assessment(run, 'host_ai_triage', args['hostAiTriage'])
            if args.get("agentReview") is not None:
                if not isinstance(args["agentReview"], dict): raise ValueError("agentReview must be an object")
                run["agentReview"] = normalize_assessment(run, 'agent_review', args['agentReview'])
            if run["mode"] in ("scan-ai", "scan-agent") and run["consent"].get("aiTriage") is True:
                notes = (run.get("hostAiTriage") or {}).get("findingNotes", [])
                expected = set(range(finding_count))
                actual = {item.get("findingIndex") for item in notes if isinstance(item, dict)}
                if actual != expected:
                    raise ValueError(f"record host AI triage for every finding before finalizing (missing {len(expected - actual)})")
            if run["mode"] == "scan-agent" and run["consent"].get("agentReview") is True and finding_count > 0:
                if not run.get("agentReview"):
                    raise ValueError("record approved agent review before finalizing")
                reviewed = {n.get('findingIndex') for n in run['agentReview'].get('findingNotes', [])}
                if reviewed != set(range(finding_count)):
                    raise ValueError('Independent review must cover every recorded finding before finalization')
            result = write_report(root, run, str(run_id))
            if args.get("includeReportText") is True:
                result["reportText"] = read_regular_file(Path(result['path']), MAX_REPORT)
                if Path(result['findingsPath']).is_file():
                    result["findingsText"] = read_regular_file(Path(result['findingsPath']), MAX_REPORT)
            run['finalizedReport'] = result['path']
            save_run(root, str(run_id), run)
            RUNS.pop(str(run_id), None)
            return content({**result, "runId": run_id, "finalized": True})
        if name == "system_ai_triage_payload":
            if 'runId' in args or 'reportDirectory' in args:
                if 'findings' in args:
                    raise ValueError('Use a saved lifecycle or findings, not both')
                root = report_directory(args.get('reportDirectory'))
                run = started_run(root, args.get('runId'))
                if run['consent'].get('aiTriage') is not True:
                    raise ValueError('AI triage consent is required')
                if args.get('trustedAi') is True and run['consent'].get('trustedAi') is not True:
                    raise ValueError('trustedAi consent is required')
                reconcile_results(root, str(args['runId']), run)
                findings = redact([f for scanner in run['scannerResults'] for f in scanner.get('findings', [])])
            else:
                findings = redact(args.get("findings"))
            if not isinstance(findings, list): raise ValueError("findings must be an array")
            offset = args.get("findingOffset", 0)
            if not isinstance(offset, int) or offset < 0 or offset > len(findings):
                raise ValueError("findingOffset must be a non-negative integer within the supplied finding set")
            trusted = args.get("trustedAi") is True
            return content({'findingCount': len(findings), 'findingLimit': len(findings[offset:offset + 40]), 'findingOffset': offset, 'nextOffset': offset + 40 if offset + 40 < len(findings) else None, 'privacyMode': 'trusted-ai' if trusted else 'strict-redacted', 'findings': findings[offset:offset + 40], 'instruction': 'Return findingNotes with each supplied findingId unchanged, verdict (confirmed with evidenceQuote and optional severity critical|high|medium|low|informational; needs_validation with blocker and validationPlan; rejected with reason; legacy true_positive/needs_review/false_positive still accepted), confidence 0..1, and an evidence-based note. Never confirm without quoting supplied evidence. You did not write this finding; try to refute it. Never generate scanner evidence or infer identity from index alone. Legacy findings without IDs use batch-local findingIndex and findingOffset. Secrets remain scrubbed.'})
        if name == "system_advisory_lookup":
            if args.get("allowNetwork") is not True:
                raise ValueError("OSV advisory lookup requires allowNetwork=true")
            ecosystem, package_name, version = args.get("ecosystem"), args.get("package"), args.get("version")
            if not all(isinstance(value, str) and value for value in (ecosystem, package_name, version)):
                raise ValueError("ecosystem, package, and version must be non-empty strings")
            body = json.dumps({"package": {"ecosystem": ecosystem, "name": package_name}, "version": version}).encode()
            request = urllib.request.Request("https://api.osv.dev/v1/query", data=body, headers={"Content-Type": "application/json"}, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=15) as response:
                    payload = response.read(MAX_OUTPUT + 1)
                    if len(payload) > MAX_OUTPUT:
                        raise ValueError("OSV advisory response exceeds the bounded response limit")
                    raw = json.loads(payload.decode())
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                raise ValueError(f"OSV advisory lookup failed: {exc}")
            vulnerabilities = raw.get("vulns", []) if isinstance(raw, dict) else []
            return content({"source": "OSV", "networkUsed": True, "package": {"ecosystem": ecosystem, "name": package_name, "version": version}, "vulnerabilities": [{"id": item.get("id"), "summary": item.get("summary"), "modified": item.get("modified"), "aliases": item.get("aliases", []), "references": item.get("references", [])} for item in vulnerabilities[:50] if isinstance(item, dict)]})
        raise ValueError(f"unknown tool: {name}")
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        return content({"error": str(exc)}, True)


def main() -> int:
    for line in sys.stdin:
        try:
            request = json.loads(line); method, request_id = request.get("method"), request.get("id")
            if method == "initialize": result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "mnogovid-system-scanner", "version": "0.1.0"}}
            elif method == "tools/list": result = {"tools": TOOLS}
            elif method == "tools/call": result = call(request.get("params", {}).get("name", ""), request.get("params", {}).get("arguments", {}))
            elif request_id is None: continue
            else: raise ValueError(f"method not found: {method}")
            print(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}, ensure_ascii=False), flush=True)
        except Exception as exc:
            print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": str(exc)}}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
