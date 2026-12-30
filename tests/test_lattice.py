import unittest

from mcp_lattice.lattice import Confidentiality, Integrity, SecurityLabel


class TestDualLatticeAxioms(unittest.TestCase):
    def test_join_satisfies_semilattice_axioms_across_all_pairs(self) -> None:
        all_labels = [
            SecurityLabel(c, i)
            for c in Confidentiality
            for i in Integrity
        ]
        for a in all_labels:
            # Idempotence: a ⊔ a = a
            self.assertEqual(a.join(a), a)
            for b in all_labels:
                # Commutativity: a ⊔ b = b ⊔ a
                self.assertEqual(a.join(b), b.join(a))
                # Monotonicity: confidentiality never decreases, integrity never increases
                ab = a.join(b)
                self.assertGreaterEqual(ab.confidentiality, a.confidentiality)
                self.assertLessEqual(ab.integrity, a.integrity)

        # Associativity sample across extremes and midpoints
        x = SecurityLabel(Confidentiality.PUBLIC, Integrity.TRUSTED, frozenset({"a"}))
        y = SecurityLabel(Confidentiality.CONFIDENTIAL, Integrity.VERIFIED, frozenset({"b"}))
        z = SecurityLabel(Confidentiality.SECRET, Integrity.UNTRUSTED, frozenset({"c"}))
        self.assertEqual(x.join(y).join(z), x.join(y.join(z)))

    def test_bell_lapadula_and_biba_flow_checks(self) -> None:
        clean = SecurityLabel(Confidentiality.PUBLIC, Integrity.TRUSTED)
        secret_untrusted = clean.join(
            SecurityLabel(Confidentiality.SECRET, Integrity.TRUSTED)
        ).join(
            SecurityLabel(Confidentiality.PUBLIC, Integrity.UNTRUSTED)
        )

        # Bell-LaPadula: SECRET context cannot flow to PUBLIC or INTERNAL sinks
        self.assertFalse(secret_untrusted.can_flow_confidentiality(Confidentiality.PUBLIC))
        self.assertFalse(secret_untrusted.can_flow_confidentiality(Confidentiality.INTERNAL))
        self.assertTrue(secret_untrusted.can_flow_confidentiality(Confidentiality.SECRET))

        # Biba: UNTRUSTED context cannot invoke AIRLOCKED or VERIFIED tools
        self.assertFalse(secret_untrusted.satisfies_integrity(Integrity.AIRLOCKED))
        self.assertFalse(secret_untrusted.satisfies_integrity(Integrity.VERIFIED))
        self.assertTrue(secret_untrusted.satisfies_integrity(Integrity.UNTRUSTED))

        # Endorsement raises integrity while preserving confidentiality
        endorsed = secret_untrusted.endorse(Integrity.AIRLOCKED, tag="pydantic_airlock")
        self.assertEqual(endorsed.integrity, Integrity.AIRLOCKED)
        self.assertEqual(endorsed.confidentiality, Confidentiality.SECRET)
        self.assertIn("endorsed:pydantic_airlock", endorsed.compartments)

    def test_parse_rejects_booleans_and_unsupported_types(self) -> None:
        for bad in (True, False, None, [], {}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Confidentiality.parse(bad)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    Integrity.parse(bad)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
