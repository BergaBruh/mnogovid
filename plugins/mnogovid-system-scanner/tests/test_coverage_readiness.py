import unittest
from pathlib import Path
from unittest.mock import patch

from test_system_mcp import system_mcp


class CoverageReadinessTests(unittest.TestCase):
    def test_plan_distinguishes_missing_sudo_from_missing_executable(self):
        found = {"packageManagers": ["apt-get"], "containerRuntimes": [], "serviceHints": []}
        with patch.object(system_mcp, "discover_host", return_value=found), \
             patch.object(system_mcp, "recommend_host", return_value=["clamav"]), \
             patch.object(system_mcp, "trusted_executable", side_effect=lambda name: None if name == "sudo" else "/usr/bin/clamscan"):
            result = system_mcp.plan(Path("/tmp"))
        missing = result["installationGuide"]["missingAdapters"][0]
        self.assertEqual(missing["group"], "malware")
        self.assertTrue(missing["executableAvailable"])
        self.assertFalse(result["runs"][0]["available"])

    def test_report_groups_gaps_and_preserves_unknown_adapters(self):
        run = {"scannerResults": [{"adapter": "clamav", "resultStatus": "failed", "stderrSnippet": "missing signatures"}],
               "skippedScanners": [{"adapter": "mysql-status", "reason": "scope denied"}, {"adapter": "custom", "reason": "not available"}],
               "mode": "scan", "scopeGroups": ["malware"]}
        report = system_mcp.render_report(Path("/tmp"), run, "test")
        self.assertIn("### Malware and rootkits", report)
        self.assertIn("### Nginx and database service posture", report)
        self.assertIn("### Other", report)
        self.assertIn("scope denied", report)
        self.assertIn("missing signatures", report)

    def test_tshark_recovery_discloses_temporary_capture(self):
        self.assertIn("temporary packet capture", system_mcp.scanner_recovery({"adapter": "tshark-summary"}))

    def test_command_offers_safe_setup_before_scan_on_both_clients(self):
        root = Path(__file__).resolve().parents[1]
        for path in (root / "commands/system-scan.md", root / "adapters/opencode/.opencode/commands/system-scan.md"):
            text = path.read_text(encoding="utf-8")
            self.assertIn("Before scanning, if malware or integrity is selected", text)
            self.assertIn("https://docs.clamav.net/manual/Usage/SignatureManagement.html", text)
            self.assertIn("https://aide.github.io/doc/", text)
            self.assertIn("https://github.com/Cisco-Talos/clamav", text)
            self.assertIn("https://github.com/aide/aide", text)
            self.assertIn("https://clamav-mirror.ru/ is a user-suggested third-party mirror", text)
            self.assertIn("initialize a baseline on a potentially compromised host", text)

    def test_all_adapters_align_with_groups_package_hints_and_init(self):
        import json
        import subprocess
        import sys
        import tempfile
        from test_system_mcp import INIT_PATH

        known_categories = {cat for group in system_mcp.SCAN_GROUPS.values() for cat in group["categories"]}
        for ident, spec in system_mcp.ADAPTERS.items():
            self.assertIn(spec["category"], known_categories, f"unmapped category for {ident}")
            self.assertIn(ident, system_mcp.PACKAGE_HINTS, f"missing PACKAGE_HINTS for {ident}")
            self.assertIn(system_mcp.adapter_group(ident), system_mcp.SCAN_GROUPS)

        with tempfile.TemporaryDirectory() as tmp:
            completed = subprocess.run([sys.executable, str(INIT_PATH), tmp, "--json"], capture_output=True, text=True, check=False)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            out = json.loads(completed.stdout)
            self.assertEqual(out["adapterCatalogCount"], len(system_mcp.ADAPTERS))
            self.assertTrue(out["packageHintCoverage"])
            self.assertEqual(out["scanGroups"], list(system_mcp.SCAN_GROUPS))
            guide = out["installationGuide"]
            self.assertIn("missingAdapters", guide)
            for key in ("osFamily", "distroId", "distroVersion", "preferredPackageManager", "setupSkill", "readyForSetupCount", "configAttentionAdapters"):
                self.assertIn(key, guide)
            self.assertEqual(guide["setupSkill"], "system-setup")

    def test_detect_os_family(self):
        cases = [
            ({"id": "debian"}, "debian"),
            ({"id": "ubuntu", "id_like": "debian"}, "debian"),
            ({"id": "pop", "id_like": "ubuntu debian"}, "debian"),
            ({"id": "fedora"}, "rhel"),
            ({"id": "rocky", "id_like": "rhel centos fedora"}, "rhel"),
            ({"id": "almalinux", "id_like": "rhel centos fedora"}, "rhel"),
            ({"id": "amzn", "id_like": "centos rhel fedora"}, "rhel"),
            ({"id": "arch"}, "arch"),
            ({"id": "endeavouros", "id_like": "arch"}, "arch"),
            ({"id": "customderiv", "id_like": "arch"}, "arch"),
            ({"id": "opensuse-tumbleweed", "id_like": "opensuse suse"}, "suse"),
            ({"id": "alpine"}, "alpine"),
            ({"id": "mystery"}, "unknown"),
            ({}, "unknown"),
        ]
        for os_release, expected in cases:
            with self.subTest(os_release=os_release):
                self.assertEqual(system_mcp.detect_os_family(os_release), expected)

    def test_installation_guide_classifies_skip_reasons_source_tiers_and_config_attention(self):
        arch_found = {
            "os": {"id": "arch", "version_id": ""},
            "packageManagers": ["pacman"],
            "containerRuntimes": [],
            "serviceHints": [],
            "aiServiceHints": [],
        }
        runs = [
            {"adapter": "clamav", "executable": "clamscan", "executableAvailable": True, "available": True},
            {"adapter": "rkhunter", "executable": "rkhunter", "executableAvailable": True, "available": False},
            {"adapter": "debsecan", "executable": "debsecan", "executableAvailable": False, "available": False},
            {"adapter": "kube-bench", "executable": "kube-bench", "executableAvailable": False, "available": False},
            {"adapter": "mysql-status", "executable": "mysqladmin", "executableAvailable": False, "available": False},
            {"adapter": "ai-endpoint-probe", "executable": "curl", "executableAvailable": False, "available": False},
            {"adapter": "trivy-rootfs", "executable": "trivy", "executableAvailable": False, "available": False},
            {"adapter": "aide", "executable": "aide", "executableAvailable": False, "available": False},
            {"adapter": "selinux-status", "executable": "sestatus", "executableAvailable": False, "available": False},
        ]
        guide = system_mcp.installation_guide(arch_found, runs)
        self.assertEqual(guide["osFamily"], "arch")
        self.assertEqual(guide["preferredPackageManager"], "pacman")
        self.assertEqual(guide["setupSkill"], "system-setup")
        self.assertEqual(guide["readyForSetupCount"], 3)
        self.assertEqual([item["adapter"] for item in guide["configAttentionAdapters"]], ["clamav"])
        self.assertTrue(guide["configAttentionAdapters"][0]["setup"]["configRequired"])

        by_name = {item["adapter"]: item for item in guide["missingAdapters"]}
        self.assertEqual(by_name["rkhunter"]["skipReason"], "missing_sudo")
        self.assertFalse(by_name["rkhunter"]["installable"])
        self.assertEqual(by_name["debsecan"]["skipReason"], "wrong_distro_family")
        self.assertEqual(by_name["debsecan"]["sourceTier"], "not-applicable")
        self.assertEqual(by_name["kube-bench"]["skipReason"], "runtime_not_detected")
        self.assertEqual(by_name["mysql-status"]["skipReason"], "service_not_detected")
        self.assertEqual(by_name["ai-endpoint-probe"]["skipReason"], "service_not_detected")
        self.assertTrue(by_name["trivy-rootfs"]["installable"])
        self.assertEqual(by_name["trivy-rootfs"]["sourceTier"], "official")
        self.assertTrue(by_name["aide"]["installable"])
        self.assertEqual(by_name["aide"]["sourceTier"], "aur")
        self.assertTrue(by_name["aide"]["setup"]["baselineSensitive"])
        self.assertEqual(by_name["selinux-status"]["sourceTier"], "unknown")

        debian_found = {"os": {"id": "ubuntu", "version_id": "24.04", "id_like": "debian"}, "packageManagers": ["apt-get"]}
        deb_guide = system_mcp.installation_guide(debian_found, [
            {"adapter": "trivy-rootfs", "executable": "trivy", "executableAvailable": False, "available": False},
            {"adapter": "rpm-verify", "executable": "rpm", "executableAvailable": False, "available": False},
        ])
        deb_by_name = {item["adapter"]: item for item in deb_guide["missingAdapters"]}
        self.assertEqual(deb_by_name["trivy-rootfs"]["sourceTier"], "vendor-repo")
        self.assertEqual(deb_by_name["rpm-verify"]["skipReason"], "wrong_distro_family")

        rhel_found = {"os": {"id": "rocky", "version_id": "9", "id_like": "rhel centos fedora"}, "packageManagers": ["dnf"]}
        rhel_guide = system_mcp.installation_guide(rhel_found, [
            {"adapter": "clamav", "executable": "clamscan", "executableAvailable": False, "available": False},
            {"adapter": "tshark-summary", "executable": "tshark", "executableAvailable": False, "available": False},
        ])
        rhel_by_name = {item["adapter"]: item for item in rhel_guide["missingAdapters"]}
        self.assertEqual(rhel_by_name["clamav"]["sourceTier"], "epel")
        self.assertEqual(rhel_by_name["tshark-summary"]["candidatePackages"]["dnf"], "wireshark-cli")

        alpine_found = {"os": {"id": "alpine", "version_id": "3.20"}, "packageManagers": ["apk"]}
        alpine_guide = system_mcp.installation_guide(alpine_found, [
            {"adapter": "rkhunter", "executable": "rkhunter", "executableAvailable": False, "available": False},
            {"adapter": "tshark-summary", "executable": "tshark", "executableAvailable": False, "available": False},
            {"adapter": "lynis", "executable": "lynis", "executableAvailable": False, "available": False},
        ])
        alp_by_name = {item["adapter"]: item for item in alpine_guide["missingAdapters"]}
        self.assertEqual(alp_by_name["rkhunter"]["sourceTier"], "unknown")
        self.assertEqual(alp_by_name["lynis"]["sourceTier"], "unknown")
        self.assertEqual(alp_by_name["tshark-summary"]["candidatePackages"]["apk"], "tshark")

    def test_system_setup_skill_references_and_command_ordering(self):
        root = Path(__file__).resolve().parents[1]
        skill_dir = root / "skills" / "system-setup"
        skill_text = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("name: system-setup", skill_text)
        for ref_name in ("debian.md", "rhel.md", "arch.md"):
            ref_path = skill_dir / "references" / ref_name
            self.assertTrue(ref_path.is_file(), f"missing reference {ref_path}")
            self.assertIn(f"references/{ref_name}", skill_text)
            ref_text = ref_path.read_text(encoding="utf-8")
            self.assertNotIn("visudo", ref_text.lower())
            self.assertNotIn("sudoers.d", ref_text.lower())
            self.assertIn("https://docs.clamav.net/manual/Usage/SignatureManagement.html", ref_text)
            self.assertIn("https://aide.github.io/doc/", ref_text)
            self.assertIn("https://clamav-mirror.ru/", ref_text)
            self.assertIn("potentially compromised host", ref_text)
        self.assertIn("No sudoers changes", skill_text)
        self.assertIn("ForwardAgent=no", skill_text)
        self.assertIn("Never read `~/.ssh/config`", skill_text)
        self.assertIn("system_bootstrap", skill_text)
        self.assertNotIn("visudo", skill_text.lower())

        for rel in ("commands/system-scan.md", "adapters/opencode/.opencode/commands/system-scan.md"):
            text = (root / rel).read_text(encoding="utf-8")
            boot_pos = text.index("**Bootstrap:**")
            setup_pos = text.index("**Setup (optional, `system-setup` skill):**")
            scope_pos = text.index("**Scope:**")
            self.assertLess(boot_pos, setup_pos)
            self.assertLess(setup_pos, scope_pos)


if __name__ == "__main__":
    unittest.main()
