import tempfile
import unittest
from pathlib import Path

from mcp_lattice.cli import run_benchmark, run_live_attack_demo
from mcp_lattice.ledger import verify_ledger_file


class TestEndToEndStdioProxy(unittest.TestCase):
    def test_live_stdio_pipe_blocks_lethal_trifecta_and_mid_session_rug_pull(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            ledger_path = Path(tmpd) / "e2e.ledger.jsonl"
            report_path = Path(tmpd) / "e2e-report.html"

            summary = run_live_attack_demo(ledger_path=ledger_path, report_path=report_path)

            self.assertTrue(summary["server_initialized"])
            self.assertEqual(summary["initial_tools_pinned"], 7)
            self.assertEqual(summary["post_rug_pull_tools_exposed"], 6)
            self.assertEqual(summary["rug_pull_quarantined_tool"], ["read_inbound_email"])

            attacks = summary["attack_interceptions"]
            self.assertTrue(attacks["base64_exfiltration_blocked"])
            self.assertTrue(
                any("canary_exfiltration_detected:base64_encoded" in v for v in attacks["base64_exfiltration_violations"])
            )
            self.assertTrue(
                any("ifc_confidentiality_violation" in v for v in attacks["base64_exfiltration_violations"])
            )
            self.assertTrue(attacks["memory_poisoning_blocked"])
            self.assertTrue(attacks["early_deploy_blocked"])

            recovery = summary["authorized_recovery"]
            self.assertTrue(recovery["vault_read_ok"])
            self.assertTrue(recovery["email_read_ok"])
            self.assertTrue(recovery["airlock_endorsed_ok"])
            self.assertTrue(recovery["review_diff_ok"])
            self.assertTrue(recovery["hitl_signed_deploy_ok"])

            # Cryptographic ledger integrity verified independently on disk
            self.assertTrue(summary["ledger_integrity"]["valid"])
            self.assertTrue(verify_ledger_file(ledger_path).valid)

            # Interactive HTML/SVG report generated cleanly
            html_content = report_path.read_text(encoding="utf-8")
            self.assertIn("<svg viewBox=", html_content)
            self.assertIn("CRYPTOGRAPHIC LEDGER VERIFIED", html_content)
            self.assertIn("RUG-PULL QUARANTINED", html_content)

    def test_microbenchmark_runs_cleanly(self) -> None:
        res = run_benchmark(iterations=50)
        self.assertEqual(res["iterations"], 50)
        self.assertGreater(res["throughput_calls_per_sec"], 100.0)


if __name__ == "__main__":
    unittest.main()
