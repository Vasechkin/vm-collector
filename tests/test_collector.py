from __future__ import annotations

import json
import subprocess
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

    def test_nfs_timeout_keeps_local_metrics_and_later_commands(self) -> None:
        document = collector.load_commands(Path("config/commands.json.exampl"))
        selected = collector.selected_commands(document, "linux", "full")
        commands = [item for item in selected if item["name"] in ("filesystems", "ip-addresses")]
        site = collector.Site("SITE", "ssh", "", "", "reader", "", False, "", "")
        host = collector.Host("SITE", "test-vm", "ORG", "SYS", "prod", "linux", True, "")
        output = '{"filesystems":[{"target":"/","fstype":"ext4","size":100}]}'
        responses = [
            (0, output, "", 0.1, False, 1),
            (0, output, "", 0.1, False, 1),
            (124, "", "", 3.1, False, 1),
            (0, "[]", "", 0.1, False, 1),
        ]
        with tempfile.TemporaryDirectory() as directory:
            with patch("vm_collector.run_remote", side_effect=responses) as remote:
                report = collector.collect_host(site, host, host.host, commands, Path(directory), 60, 2, 3)
        calls = [call.args[2:] for call in remote.call_args_list]
        self.assertIn("-t nonfs,nfs4,autofs", calls[1][0])
        self.assertEqual(calls[1][1:], (60, 2))
        self.assertIn("timeout --kill-after=2s 3s", calls[2][0])
        self.assertEqual(calls[2][1:], (8, 0))
        self.assertEqual(calls[3][1:], (60, 2))
        records = {record["name"]: record for record in report["commands"]}
        self.assertTrue(records["filesystems-nfs"]["timed_out"])
        self.assertTrue(records["filesystems-nfs"]["optional"])
        self.assertEqual(records["ip-addresses"]["exit_code"], 0)
        self.assertTrue(report["success"])
        self.assertEqual(report["optional_errors"], 1)
        results = {row["entity"]: row["items"] for row in report["entities"]}
        self.assertEqual(results["filesystems"], json.loads(output))
        self.assertNotIn("filesystems_nfs", results)

    def test_custom_filesystem_commands_keep_their_timeouts(self) -> None:
        custom = {"name": "filesystems", "category": "hardware", "command": "df -l"}
        self.assertEqual(list(collector.command_plan([custom], 60, 2, 3)), [(custom, 60, 2)])

    def test_nfs_command_without_mounts_returns_an_empty_inventory(self) -> None:
        selected = collector.selected_commands(collector.load_commands(Path("config/commands.json.exampl")), "linux", "full")
        definition = next(item for item in selected if item["name"] == "filesystems")
        nfs, _, _ = list(collector.command_plan([definition], 60, 2, 3))[-1]
        command = "findmnt() { return 1; }; timeout() { return 42; }; " + nfs["command"]
        result = subprocess.run(["sh", "-c", command], check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(result.stdout), {"filesystems": []})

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
