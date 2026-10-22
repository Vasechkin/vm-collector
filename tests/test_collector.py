from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import vm_collector as collector
from secure_output import redact_text


class CollectorTests(unittest.TestCase):
    def test_examples_are_valid_json_and_profiles(self) -> None:
        document = collector.load_commands(Path("config/commands.json.exampl"))
        linux = collector.selected_commands(document, "linux", "full")
        windows = collector.selected_commands(document, "windows-powershell", "full")
        self.assertGreaterEqual(len(linux), 20)
        self.assertGreaterEqual(len(windows), 15)
        self.assertTrue(all(item.get("category") for item in linux + windows))

    def test_core_excludes_full_commands(self) -> None:
        document = collector.load_commands(Path("config/commands.json.exampl"))
        selected = collector.selected_commands(document, "linux", "core")
        self.assertTrue(selected)
        self.assertTrue(all(item.get("level", "core") == "core" for item in selected))

    def test_mutating_linux_command_is_rejected(self) -> None:
        document = {"profiles": {"bad": [{"name": "bad", "category": "os", "command": "sudo systemctl restart sshd"}]}}
        with self.assertRaisesRegex(ValueError, "unsafe"):
            collector.selected_commands(document, "bad", "core")

    def test_mutating_powershell_command_is_rejected(self) -> None:
        document = {"profiles": {"bad": [{"name": "bad", "category": "os", "command": "Restart-Service sshd"}]}}
        with self.assertRaisesRegex(ValueError, "unsafe"):
            collector.selected_commands(document, "bad", "core")

    def test_sensitive_files_are_rejected(self) -> None:
        document = {"profiles": {"bad": [{"name": "bad", "category": "identity", "command": "cat /etc/shadow"}]}}
        with self.assertRaisesRegex(ValueError, "secret-reading"):
            collector.selected_commands(document, "bad", "core")

    def test_redaction_covers_common_formats(self) -> None:
        source = (
            '"password": "one"\nTOKEN=two\nsecret: three\n'
            '<client_secret>four</client_secret>\nAuthorization: Bearer five\n'
            'https://user:six@example.invalid/path\n'
        )
        protected = redact_text(source)
        for secret in ("one", "two", "three", "four", "five", "six"):
            self.assertNotIn(secret, protected)
        self.assertGreaterEqual(protected.count("<REDACTED>"), 6)

    def test_node_identity_uses_labels(self) -> None:
        node = {"metadata": {"name": "uuid", "labels": {"env": "app-01"}}, "spec": {"hostname": "other"}}
        target, candidates = collector.node_identity(node)
        self.assertEqual(target, "uuid")
        self.assertIn("app-01", candidates)

    def test_discovery_prefers_exact_hostname_over_duplicate_label(self) -> None:
        site = collector.Site("SITE", "teleport", "proxy", "user", "root", "", True, "", "")
        host = collector.Host("SITE", "app-01", "ORG", "SYS", "prod", "linux", True, "")
        nodes = [
            {"metadata": {"name": "uuid-1", "labels": {"server": "app-01"}},
             "spec": {"hostname": "app-01.example.test"}},
            {"metadata": {"name": "uuid-2", "labels": {"server": "app-01"}},
             "spec": {"hostname": "app-02.example.test"}},
        ]
        with patch("vm_collector.run_process", return_value=(0, json.dumps(nodes), "", 0.1, False)):
            targets, errors = collector.discover_targets(site, [host])
        self.assertEqual(targets[("SITE", "app-01")], "uuid-1")
        self.assertEqual(errors, {})

    def test_discover_all_vms_requires_label_and_infers_windows_profile(self) -> None:
        site = collector.Site("SITE", "teleport", "proxy", "user", "root", "", True, "", "")
        payload = [{"metadata": {"name": "teleport-id", "labels": {"managed-vm": "true", "os": "Windows Server"}},
                    "spec": {"hostname": "win-01.example.test"}},
                   {"metadata": {"name": "other", "labels": {"managed-vm": "false", "os": "linux"}},
                    "spec": {"hostname": "not-selected"}}]
        with patch("vm_collector.run_process", return_value=(0, json.dumps(payload), "", 0.1, False)):
            hosts = collector.discover_all_vms(site, "managed-vm=true")
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0].host, "win-01.example.test")
        self.assertEqual(hosts[0].resource, "teleport-id")
        self.assertEqual(hosts[0].profile, "windows-powershell")

    def test_discover_all_vms_rejects_missing_os_without_fallback(self) -> None:
        site = collector.Site("SITE", "teleport", "proxy", "user", "root", "", True, "", "")
        payload = [{"metadata": {"name": "vm-01", "labels": {"managed-vm": "true"}},
                    "spec": {"hostname": "vm-01"}}]
        with patch("vm_collector.run_process", return_value=(0, json.dumps(payload), "", 0.1, False)):
            with self.assertRaisesRegex(ValueError, "discover-default-profile"):
                collector.discover_all_vms(site, "managed-vm=true")

    def test_security_example_is_parseable(self) -> None:
        data = json.loads(Path("config/security.json.exampl").read_text())
        self.assertTrue(data["archive"]["enabled"])


if __name__ == "__main__":
    unittest.main()
