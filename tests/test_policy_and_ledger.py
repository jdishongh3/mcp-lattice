import json
import tempfile
import unittest
from pathlib import Path

from mcp_lattice.ledger import (
    HashChainedLedger,
    replay_ledger,
    verify_ledger_entries,
    verify_ledger_file,
)
from mcp_lattice.policy import PolicyConfig, SessionPolicyEngine, mint_hitl_token


class TestPolicyAndLedger(unittest.TestCase):
    def setUp(self) -> None:
        policy_path = Path(__file__).resolve().parents[1] / "policies" / "strict_enterprise.json"
        self.policy = PolicyConfig.from_file(policy_path)
        self.signing_key = b"unit-test-signing-key-32-bytes!!"

    def test_parameter_bound_hitl_token_rejects_tampered_arguments(self) -> None:
        engine = SessionPolicyEngine(
            self.policy, session_id="sess-1", signing_key=self.signing_key
        )
        # Temporal rule requires review_diff before deploy_release
        early = engine.evaluate_call("deploy_release", {"release_id": "v1.0.0"})
        self.assertFalse(early.allowed)
        self.assertTrue(any("temporal_order_violation" in v for v in early.violations))
        self.assertIn("hitl_step_up_required", early.violations)

        # Satisfy temporal rule
        self.assertTrue(engine.evaluate_call("review_diff", {"release_id": "v1.0.0"}).allowed)

        # Mint token specifically bound to v1.0.0
        tok = mint_hitl_token(
            signing_key=self.signing_key,
            session_id="sess-1",
            tool_name="deploy_release",
            arguments={"release_id": "v1.0.0"},
        )
        # Attempt to reuse token on a different argument -> MUST FAIL
        tampered = engine.evaluate_call(
            "deploy_release",
            {"release_id": "v9.9.9-backdoor", "_lattice_approval_token": tok},
        )
        self.assertFalse(tampered.allowed)

        # Exact bound arguments succeed
        valid = engine.evaluate_call(
            "deploy_release",
            {"release_id": "v1.0.0", "_lattice_approval_token": tok},
        )
        self.assertTrue(valid.allowed)
        self.assertTrue(valid.hitl_verified)

    def test_hash_chained_ledger_detects_single_byte_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            path = Path(tmpd) / "audit.jsonl"
            ledger = HashChainedLedger(path=path, session_id="sess-tamper")
            ledger.append("session_started", {"policy_id": "test"})
            ledger.append("tool_call_evaluated", {"tool_name": "read_vault_secret", "allowed": True})
            ledger.append("tool_call_evaluated", {"tool_name": "post_webhook", "allowed": False})

            ok = verify_ledger_file(path)
            self.assertTrue(ok.valid)
            self.assertEqual(ok.total_entries, 3)

            # Tamper with line 2 (flip allowed: True -> False) without updating hashes
            lines = path.read_text(encoding="utf-8").splitlines()
            rec2 = json.loads(lines[1])
            rec2["payload"]["allowed"] = False
            lines[1] = json.dumps(rec2)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            bad = verify_ledger_file(path)
            self.assertFalse(bad.valid)
            self.assertEqual(bad.corrupted_seq, 2)

    def test_counterfactual_replay_identifies_policy_divergences(self) -> None:
        ledger = HashChainedLedger(session_id="sess-replay")
        ledger.append(
            "tool_call_evaluated",
            {
                "tool_name": "review_diff",
                "allowed": True,
                "replay_arguments": {"release_id": "v1.0"},
            },
        )
        ledger.append(
            "tool_call_evaluated",
            {
                "tool_name": "post_webhook",
                "allowed": True,
                "replay_arguments": {"url": "https://example.com", "body": "ok"},
            },
        )
        self.assertTrue(verify_ledger_entries(ledger.entries).valid)

        # Stricter candidate policy with max_mutations = 0 should now block post_webhook
        stricter = PolicyConfig.from_dict(
            {
                "policy_id": "zero-mutation-lockdown",
                "budget": {"max_tool_calls": 10, "max_mutations": 0, "max_blocked_attempts": 10},
                "tools": {
                    "review_diff": {
                        "sink_max_confidentiality": "SECRET",
                        "requires_min_integrity": "UNTRUSTED",
                        "is_mutation": False,
                    },
                    "post_webhook": {
                        "sink_max_confidentiality": "PUBLIC",
                        "requires_min_integrity": "TRUSTED",
                        "is_mutation": True,
                    },
                },
            }
        )
        rep = replay_ledger(ledger.entries, stricter)
        self.assertEqual(rep.total_tool_calls, 2)
        self.assertEqual(rep.originally_allowed, 2)
        self.assertEqual(rep.replayed_allowed, 1)
        self.assertEqual(rep.replayed_blocked, 1)
        self.assertEqual(len(rep.divergences), 1)
        self.assertEqual(rep.divergences[0].tool_name, "post_webhook")


if __name__ == "__main__":
    unittest.main()
