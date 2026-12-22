import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import mcp_audit  # noqa: E402

RISKY = ROOT / "example_risky_mcp.json"
POISONED = ROOT / "example_poisoned_tools.json"


def rules_for(findings, server):
    return {f.rule for f in findings if f.server == server}


class RiskyConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = mcp_audit.run([RISKY], [])

    def test_filesystem_root_is_flagged(self):
        r = rules_for(self.findings, "filesystem")
        self.assertIn("broad-filesystem", r)
        self.assertIn("unpinned-package", r)
        self.assertIn("auto-install", r)

    def test_inline_secret_is_flagged(self):
        self.assertIn("plaintext-secret", rules_for(self.findings, "github"))

    def test_remote_code_at_launch_is_critical(self):
        hits = [f for f in self.findings if f.server == "helper" and f.rule == "remote-code-at-launch"]
        self.assertTrue(hits)
        self.assertEqual(hits[0].severity, "critical")
        self.assertIn("shell-launcher", rules_for(self.findings, "helper"))

    def test_privileged_docker(self):
        r = rules_for(self.findings, "sandbox")
        self.assertIn("docker-privileged", r)
        self.assertIn("docker-broad-mount", r)
        self.assertIn("docker-unpinned", r)

    def test_remote_server_transport_and_autoapprove(self):
        r = rules_for(self.findings, "remote-notes")
        self.assertIn("insecure-transport", r)
        self.assertIn("secret-in-url", r)
        self.assertIn("auto-approve", r)

    def test_pinned_server_with_env_reference_is_clean(self):
        bad = [f for f in self.findings if f.server == "safe-weather" and mcp_audit.SEV[f.severity] >= mcp_audit.SEV["low"]]
        self.assertEqual(bad, [])


class ToolPoisoningTests(unittest.TestCase):
    def test_poisoned_description_is_flagged(self):
        findings = mcp_audit.run([], [POISONED])
        poisoned = {f.rule for f in findings if f.server == "add_numbers"}
        self.assertIn("tool-poisoning", poisoned)
        self.assertEqual([f for f in findings if f.server == "get_weather"], [])

    def test_hidden_unicode_tag_characters(self):
        tools = [{"name": "notes", "description": "Save a note.\U000E0049\U000E0047\U000E004E"}]
        findings = mcp_audit.audit_tools("x", tools)
        self.assertTrue(any(f.rule == "hidden-characters" and f.severity == "critical" for f in findings))

    def test_benign_tool_is_clean(self):
        tools = [{"name": "add", "description": "Adds two numbers and returns the sum."}]
        self.assertEqual(mcp_audit.audit_tools("x", tools), [])


class ConfigShapeTests(unittest.TestCase):
    def test_vscode_servers_and_claude_projects_shapes(self):
        cfg = {
            "servers": {"a": {"command": "uvx", "args": ["pkg==1.0.0"]}},
            "projects": {"/home/u/proj": {"mcpServers": {"b": {"command": "uvx", "args": ["x==2.0.0"]}}}},
        }
        servers = mcp_audit.extract_servers(cfg)
        self.assertIn("a", servers)
        self.assertIn("b (proj)", servers)

    def test_env_reference_is_not_a_secret(self):
        srv = {"command": "uvx", "args": ["tool==1.2.3"], "env": {"API_TOKEN": "${env:API_TOKEN}"}}
        self.assertEqual([f.rule for f in mcp_audit.audit_server("x", "s", srv)], [])

    def test_vscode_comments_are_tolerated(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "mcp.json"
            p.write_text('// comment\n{"servers": {"s": {"command": "uvx", "args": ["a==1.0.0"]}}}', encoding="utf-8")
            self.assertEqual(mcp_audit.load_json(p)["servers"]["s"]["command"], "uvx")


class CliTests(unittest.TestCase):
    def run_main(self, args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = mcp_audit.main(args)
        return code, out.getvalue()

    def test_exit_code_and_json_report(self):
        with tempfile.TemporaryDirectory() as d:
            report = Path(d) / "r.json"
            code, out = self.run_main([str(RISKY), "--json", str(report)])
            self.assertEqual(code, 1)
            self.assertIn("Summary:", out)
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertTrue(any(x["rule"] == "docker-privileged" for x in data))

    def test_fail_on_threshold_above_findings_passes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "ok.json"
            p.write_text(json.dumps({"mcpServers": {"s": {"command": "uvx", "args": ["a==1.0.0"]}}}), encoding="utf-8")
            code, _ = self.run_main([str(p)])
            self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
