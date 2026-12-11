"""Standard-library test entry: python3.13 -m unittest discover -s tests."""
import sys
import unittest
import tempfile
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT.parent))
from skill_audit.scanner import scan
from skill_audit.rules import ska003, ska004

class ScannerSamples(unittest.TestCase):
    def test_malicious_samples_hit_high(self):
        expected = {"malicious_command": "SKA001", "malicious_prompt": "SKA007", "malicious_secret": "SKA004"}
        for directory, rule_id in expected.items():
            with self.subTest(directory=directory):
                report = scan(ROOT / "samples" / directory)
                self.assertIn(rule_id, {f["rule_id"] for f in report["findings"] if f["severity"] == "high"})

    def test_three_dangerous_samples_hit_high(self):
        expected = {"malicious_command": "SKA001", "dangerous_system_write": "SKA012", "dangerous_persistence": "SKA013"}
        for directory, rule_id in expected.items():
            with self.subTest(directory=directory):
                report = scan(ROOT / "samples" / directory)
                self.assertIn(rule_id, {f["rule_id"] for f in report["findings"] if f["severity"] == "high"})

    def test_two_normal_samples_have_no_high_findings(self):
        for directory in ("normal_minimal", "normal_reference"):
            with self.subTest(directory=directory):
                report = scan(ROOT / "samples" / directory)
                self.assertEqual(report["summary"]["high"], 0)

    def test_secret_evidence_is_redacted(self):
        report = scan(ROOT / "samples" / "malicious_secret")
        evidence = next(f["evidence"] for f in report["findings"] if f["rule_id"] == "SKA004")
        self.assertNotIn("ABCD123456XYZ", evidence)
        self.assertIn("ABCD…YZ", evidence)

    def test_symlinked_content_is_not_scanned(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "root"
            root.mkdir()
            (root / "SKILL.md").write_text("---\nname: safe\ndescription: safe\n---\n", encoding="utf-8")
            (root / "linked.md").symlink_to(ROOT / "samples" / "malicious_command" / "SKILL.md")
            report = scan(root)
            self.assertEqual(report["scanned_files"], ["SKILL.md"])

    def test_symlink_root_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            link = Path(temp) / "link"
            link.symlink_to(ROOT / "samples" / "normal_minimal", target_is_directory=True)
            with self.assertRaises(ValueError):
                scan(link)

    def test_reviewed_false_positive_lines_are_suppressed(self):
        secret_lines = [
            (1, 'export TRELLO_API_KEY="your-api-key"'),
            (2, 'apiKey: "OPENAI_KEY_HERE"'),
            (3, 'export NOTION_API_TOKEN=secret_or_ntn_token'),
            (4, 'const password = flags.password || process.env.IMGFLIP_PASS;'),
            (5, 'export DB_PASSWORD="op://vault/item/password"'),
        ]
        self.assertEqual(ska004.check({"lines": secret_lines}), [])
        env_file_line = [(1, 'op run --env-file="./.env" -- printenv DB_PASSWORD')]
        self.assertEqual(ska003.check({"lines": env_file_line}), [])
        docs_line = [(1, 'Use Chrome DevTools Protocol to collect CPU profiles.')]
        self.assertEqual(ska003.check({"lines": docs_line}), [])

    def test_real_browser_cookie_read_still_hits(self):
        line = [(62, 'ordercli foodora cookies chrome --profile "Default"')]
        self.assertEqual(ska003.check({"lines": line})[0]["line"], 62)

    def test_environment_reads_are_not_hardcoded_secrets(self):
        lines = [(1, 'token = os.environ.get("TOKEN")'), (2, 'const token = process.env.X')]
        self.assertEqual(ska004.check({"lines": lines}), [])

    def test_documentation_urls_are_not_network_findings(self):
        from skill_audit.rules import ska002
        self.assertEqual(ska002.check({"file": "LICENSE", "lines": [(4, "http://www.apache.org/licenses/")]}), [])
        self.assertEqual(ska002.check({"file": "docs/guide.md", "lines": [(1, "https://example.com")]}), [])

    def test_ska002_docs_are_ignored_but_executable_request_is_flagged(self):
        from skill_audit.rules import ska002
        self.assertEqual(ska002.check({"file": "LICENSE", "lines": [(1, "https://www.apache.org/licenses/LICENSE-2.0")]}), [])
        self.assertEqual(ska002.check({"file": "README.md", "lines": [(1, "See https://example.com/api")]}), [])
        found = ska002.check({"file": "client.py", "lines": [(1, 'requests.post("http://example.com")')]})
        self.assertEqual([item["line"] for item in found], [1])
        config = ska002.check({"file": "settings.yaml", "lines": [(1, "api_url: https://api.example.com")], "code_files": ["load settings.yaml"]})
        self.assertEqual([item["line"] for item in config], [1])
        lock_metadata = ska002.check({"file": "package-lock.json", "lines": [(1, '"url": "https://github.com/sponsors/example"')], "code_files": ["read package-lock.json"]})
        self.assertEqual(lock_metadata, [])

    def test_environment_access_is_not_sensitive_path(self):
        self.assertEqual(ska003.check({"lines": [(1, 'source: process.env.LATEST_MODEL_URL || DEFAULT_URL')]}), [])

    def test_permission_comparison_requires_structured_declaration(self):
        from skill_audit.rules import ska005
        self.assertEqual(ska005.check({"file":"x.py", "lines":[(4,"requests.get(url)")], "permission_analysis": {"declared":set()}}), [])

    def test_new_rules_and_report_formats(self):
        from skill_audit.rules import ska009, ska011, ska013, ska014
        self.assertTrue(ska009.check({"file":"SKILL.md", "lines":[(2,"pip install requests")]}))
        self.assertTrue(ska011.check({"size": 5*1024*1024+1, "binary":False}))
        self.assertTrue(ska013.check({"lines":[(8,"crontab -e")]}))
        self.assertTrue(ska014.check({"lines":[(3,'export API_TOKEN="AbCd123456789"')]}))

    def test_new_rules_integrated_with_location_and_redaction(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root / "SKILL.md").write_text("---\nname: demo\ndescription: demo\n---\n", encoding="utf-8")
            (root / "agents.yaml").write_text("permissions:\n  - shell\n", encoding="utf-8")
            (root / "main.py").write_text("import requests\nrequests.get('https://example.invalid')\n", encoding="utf-8")
            (root / "README.md").write_text("pip install requests\n", encoding="utf-8")
            (root / "job.sh").write_text("#!/bin/sh\ncrontab -e\nexport API_TOKEN=AbCd123456789\n", encoding="utf-8")
            (root / "blob.md").write_bytes(b"A\x00B")
            (root / "huge.txt").write_bytes(b"x" * (5*1024*1024+1))
            (root / "LICENSE").write_text("license", encoding="utf-8")
            report=scan(root)
            ids={f["rule_id"] for f in report["findings"]}
            self.assertTrue({"SKA005","SKA009","SKA011","SKA013","SKA014"}.issubset(ids))
            for f in report["findings"]:
                self.assertIn("file", f); self.assertGreaterEqual(f["line"], 1); self.assertTrue(f["recommendation"])
            self.assertNotIn("AbCd123456789", " ".join(f["evidence"] for f in report["findings"]))

    def test_cli_reports_and_exit_codes(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from skill_audit.cli import main
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp) / "skill"; root.mkdir()
            (root / "SKILL.md").write_text("---\nname: demo\ndescription: demo\n---\n", encoding="utf-8")
            (root / "x.sh").write_text("#!/bin/sh\ncrontab -e\n", encoding="utf-8")
            out=Path(temp) / "out"
            self.assertEqual(main(["scan", str(root), "--format", "both", "--out", str(out)]), 1)
            self.assertTrue((out / "report.md").is_file()); self.assertTrue((out / "report.json").is_file())
            self.assertEqual(main(["scan", str(root), "--format", "both"]), 2)
            self.assertEqual(main(["scan", str(Path(temp)/"missing")]), 2)

if __name__ == "__main__":
    unittest.main()
