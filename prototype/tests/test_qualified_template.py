"""Regression cases for the fixed qualifier-preserving comparison template."""
from pathlib import Path
import unittest

from cei.baselines import run_strategy
from cei.content import collect
from cei.engine import POLICY_DIR
from cei.model import bounds_for, load_case, load_policy
from cei.view_core import view_errors


class QualifiedTemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.case = load_case(Path(__file__).resolve().parents[1] / "cases/case01_machine_variants.json")
        cls.policy = load_policy(POLICY_DIR)

    def test_operator_keeps_all_qualifiers_and_action_choices(self):
        case, rec = self.case, self.case.recipients["op_MA_patch"]
        result = run_strategy("QUALIFIED_TEMPLATE", case, self.policy, rec, "csaf")
        self.assertEqual(result.outcome, "RELEASE")
        self.assertFalse(view_errors(case, result.view))
        [claim] = [c for c in collect(case, result.view).claims if c.status]
        self.assertEqual(claim.attrs, {"retrofit": "none", "wireless": "enabled"})
        self.assertEqual(len(claim.remediations), 2)
        self.assertIsNone(claim.component)
        self.assertEqual(result.view["MA_fix"], 1)  # excludes the optional explanation
        bounds = bounds_for(case, self.policy, rec)
        self.assertTrue(all(bounds.lo[u] <= level <= bounds.hi[u] for u, level in result.view.items()))

    def test_restriction_and_empty_target_escalate(self):
        for rid in ("op_MB_basic", "op_MB_v22"):
            with self.subTest(rid=rid):
                outcome = run_strategy("QUALIFIED_TEMPLATE", self.case, self.policy, self.case.recipients[rid], "csaf")
                self.assertEqual(outcome.outcome, "ESCALATE")
                self.assertIsNone(outcome.view)


if __name__ == "__main__":
    unittest.main()
