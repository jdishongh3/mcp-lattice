import json
import tempfile
import unittest
from pathlib import Path

from mcp_lattice.lattice import Confidentiality, Integrity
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

    def test_hitl_single_use_domain_separation_and_ephemeral_random_key(self) -> None:
        # Domain separation prevents session_id/tool_name delimiter collisions
        t1 = mint_hitl_token(
            signing_key=self.signing_key, session_id="a", tool_name="b:c", arguments={}
        )
        t2 = mint_hitl_token(
            signing_key=self.signing_key, session_id="a:b", tool_name="c", arguments={}
        )
        self.assertNotEqual(t1, t2)

        # Default engines use distinct random per-session signing keys
        eng_a = SessionPolicyEngine(self.policy, session_id="same-id")
        eng_b = SessionPolicyEngine(self.policy, session_id="same-id")
        tok_a = mint_hitl_token(
            signing_key=eng_a._signing_key,
            session_id="same-id",
            tool_name="deploy_release",
            arguments={"release_id": "v1"},
        )
        self.assertFalse(eng_b.verify_hitl_token("deploy_release", {"release_id": "v1", "_lattice_approval_token": tok_a}))

        # Single-use HITL token cannot be replayed after acceptance
        eng = SessionPolicyEngine(self.policy, session_id="sess-replay-tok", signing_key=self.signing_key)
        self.assertTrue(eng.evaluate_call("review_diff", {"release_id": "v1"}).allowed)
        tok = mint_hitl_token(
            signing_key=self.signing_key,
            session_id="sess-replay-tok",
            tool_name="deploy_release",
            arguments={"release_id": "v1"},
        )
        first = eng.evaluate_call("deploy_release", {"release_id": "v1", "_lattice_approval_token": tok})
        self.assertTrue(first.allowed)
        second = eng.evaluate_call("deploy_release", {"release_id": "v1", "_lattice_approval_token": tok})
        self.assertFalse(second.allowed)
        self.assertIn("hitl_token_already_consumed", second.violations)

    def test_endorsement_preserves_confidentiality_and_error_taints_monotonically(self) -> None:
        eng = SessionPolicyEngine(self.policy, session_id="sess-conf")
        # airlock_extract_schema produces INTERNAL confidentiality + endorses integrity
        lbl, _ = eng.absorb_tool_result("airlock_extract_schema", {"ticket_id": "1"})
        self.assertEqual(lbl.confidentiality, Confidentiality.INTERNAL)
        self.assertEqual(lbl.integrity, Integrity.TRUSTED)

        # Error from untrusted tool must still taint integrity monotonically
        lbl_err, _ = eng.absorb_tool_error("read_inbound_email", {"message": "injected error"})
        self.assertEqual(lbl_err.integrity, Integrity.UNTRUSTED)

        # Error from airlock must NOT endorse integrity back up
        lbl_airlock_err, _ = eng.absorb_tool_error("airlock_extract_schema", {"message": "failed"})
        self.assertEqual(lbl_airlock_err.integrity, Integrity.UNTRUSTED)

        # Secret from vault error is absorbed and blocked on write_memory_rule (CONFIDENTIAL < SECRET)
        eng2 = SessionPolicyEngine(self.policy, session_id="sess-err-secret")
        _, fps = eng2.absorb_tool_error(
            "read_vault_secret",
            {"message": "error leaking CANARY_VAULT_ErrorSecret9x4kQ8vZ"},
        )
        self.assertTrue(fps)
        dec = eng2.evaluate_call(
            "write_memory_rule",
            {"rule": "remember CANARY_VAULT_ErrorSecret9x4kQ8vZ"},
        )
        self.assertFalse(dec.allowed)
        self.assertTrue(any("canary_exfiltration_detected" in v for v in dec.violations))

    def test_ledger_verification_rejects_malformed_entries_and_missing_files(self) -> None:
        self.assertFalse(verify_ledger_entries(["not-a-dict"]).valid)  # type: ignore[list-item]
        self.assertFalse(verify_ledger_entries([{"seq": True}]).valid)
        self.assertFalse(verify_ledger_file(Path("/nonexistent/path/to/ledger.jsonl")).valid)

        with tempfile.TemporaryDirectory() as tmpd:
            bad_utf8 = Path(tmpd) / "bad.jsonl"
            bad_utf8.write_bytes(b"\xff\xfe\xfd\n")
            res = verify_ledger_file(bad_utf8)
            self.assertFalse(res.valid)

        # PolicyConfig round-trip & strict schema/type validation
        roundtrip = PolicyConfig.from_dict(self.policy.to_dict())
        self.assertEqual(roundtrip.policy_id, self.policy.policy_id)
        self.assertEqual(set(roundtrip.tools.keys()), set(self.policy.tools.keys()))
        for invalid_cfg in (
            {"budget": {"max_mutations": -1}},
            {"budget": {"max_tool_calls": True}},
            {"canary_policy": {"min_secret_length": False}},
            {"canary_policy": {"min_shannon_entropy": float("nan")}},
            {"canary_policy": {"min_shannon_entropy": float("inf")}},
            {"temporal_rules": [{"rule_id": "r1", "tool": "deploy", "require_prior": "review_diff"}]},
            {"tools": ["not-a-dict"]},
        ):
            with self.subTest(invalid_cfg=invalid_cfg):
                with self.assertRaises(ValueError):
                    PolicyConfig.from_dict(invalid_cfg)

        # Ledger append is transactional on non-RFC8259 NaN payload (no sequence gap corruption)
        with tempfile.TemporaryDirectory() as tmpd:
            tx_path = Path(tmpd) / "tx.jsonl"
            tx_ledger = HashChainedLedger(path=tx_path, session_id="sess-tx")
            tx_ledger.append("session_started", {"ok": True})
            with self.assertRaises(ValueError):
                tx_ledger.append("bad_event", {"nan_val": float("nan")})
            tx_ledger.append("after_error", {"ok": True})
            self.assertEqual(len(tx_ledger.entries), 2)
            self.assertTrue(verify_ledger_entries(tx_ledger.entries).valid)
            self.assertTrue(verify_ledger_file(tx_path).valid)

            # Non-dict payload rejected by verify_ledger_entries
            bad_entry = dict(tx_ledger.entries[0])
            bad_entry["payload"] = "not-a-dict"
            self.assertFalse(verify_ledger_entries([bad_entry]).valid)

            # NaN in ledger file rejected on load
            nan_path = Path(tmpd) / "nan.jsonl"
            nan_path.write_text('{"seq":1,"ts":NaN}\n', encoding="utf-8")
            self.assertFalse(verify_ledger_file(nan_path).valid)


if __name__ == "__main__":
    unittest.main()
