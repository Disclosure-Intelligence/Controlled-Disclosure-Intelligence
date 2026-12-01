"""Acceptance tests OT01-OT07 for the open-world G3 and the review-driven model changes.

Run from prototype/:  python -m pytest tests/test_open_world.py
"""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cei import audit
from cei.content import collect
from cei.decision import Oracle, RecipientTarget, _applies, canonical_decisions, recipient_contexts
from cei.engine import POLICY_DIR, DisclosureProcess
from cei.model import bounds_for, load_case, load_policy
from cei.render import FORMATS, render
from cei.scope import fidelity
from cei.select import select
from cei.view_core import claim_errors, view_errors
from consumer import documents, soundness

ROOT = Path(__file__).resolve().parent.parent
CASE01 = ROOT / "cases" / "case01_machine_variants.json"
CASE02 = ROOT / "cases" / "case02_gateway_panel.json"
POLICY = load_policy(POLICY_DIR)
PROCESS = DisclosureProcess()


def _load(data: dict):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(data, f)
    try:
        return load_case(f.name)
    finally:
        Path(f.name).unlink()


def _view(case, **levels):
    v = case.empty_view()
    v.update(levels)
    return v


class OpenWorldScope(unittest.TestCase):
    def test_ot01_family_level_negative_rejected_without_mb3_row(self):
        """F3 is detected although no unassessed M-B configuration is listed."""
        data = json.loads(CASE01.read_text(encoding="utf-8"))
        data["configurations"] = [c for c in data["configurations"] if c["id"] != "MB-3"]
        del data["assessment"]["MB-3"]
        case = _load(data)
        family_only = _view(case, MB_id=1, MB_status=1, MB_cond=2, MB_just=1)
        errors = claim_errors(case, family_only)
        self.assertTrue(any(e.startswith("M-B:") and "not supported" in e for e in errors), errors)
        qualified = _view(case, MB_id=2, MB_status=1, MB_cond=2, MB_just=1)
        self.assertEqual(claim_errors(case, qualified), [])
        # The earlier closed-world rank check would have accepted the family-level claim.
        reading = documents.read(render(case, family_only, "csaf", "t"), "csaf")
        self.assertEqual(soundness.check(reading, data["configurations"], data["assessment"])["unsafe"], [])
        self.assertTrue(soundness.fidelity(reading, data)["unassessed"])

    def test_ot02_unlisted_installations_are_contexts_and_never_get_an_all_clear(self):
        case = load_case(CASE01)
        rec = case.recipients["op_MB"]
        states = recipient_contexts(case, rec)
        unmodeled = [s for s in states if s["config"].get("unmodeled")]
        self.assertTrue(unmodeled)
        sel = select(case, POLICY, rec, "csaf")
        self.assertEqual(sel.outcome, "RELEASE")
        got = canonical_decisions(case, rec, unmodeled, sel.view)
        self.assertNotIn("no_action", got)
        # a view that drops the qualifying conditions tells unlisted retrofits "no action"
        weak = {**sel.view, "MB_cond": 0}
        self.assertIn("no_action", canonical_decisions(case, rec, unmodeled, weak))
        self.assertFalse(Oracle(case, rec, "csaf").equivalent(weak))

    def test_unconfirmed_version_adds_unlisted_versions_to_contexts(self):
        """Without a version confirmation, K_r contains a version nobody has listed."""
        case = load_case(CASE01)
        sk = {**case.recipients["op_MB"].sender_knowledge, "versionConfirmed": False}
        rec = replace(case.recipients["op_MB"], sender_knowledge=sk)
        states = recipient_contexts(case, rec)
        unlisted = [s for s in states if str(s["config"]["version"]).startswith("⊥")]
        self.assertTrue(unlisted)
        confirmed = recipient_contexts(case, case.recipients["op_MB"])
        self.assertFalse([s for s in confirmed if str(s["config"]["version"]).startswith("⊥")])
        sel = select(case, POLICY, rec, "csaf")
        self.assertEqual(sel.outcome, "RELEASE")
        self.assertNotIn("no_action", canonical_decisions(case, rec, unlisted, sel.view))
        # a family-level negative statement tells an unlisted version "no action" (G2 fails)
        family_only = {**sel.view, "MB_id": case.units["MB_id"].index("family")}
        self.assertIn("no_action", canonical_decisions(case, rec, unlisted, family_only))
        self.assertFalse(Oracle(case, rec, "csaf").equivalent(family_only))

    def test_ot03_overclaim_rejected_even_if_decision_unchanged(self):
        """'affected' widened to a configuration assessed as fixed is rejected by G3."""
        case = load_case(CASE02)
        widened = {"family": "Gateway-G"}
        verdict = fidelity(case, "affected", widened)
        self.assertTrue(verdict["overstated"])
        self.assertEqual(verdict["understated"], [])
        exact = fidelity(case, "affected", {"family": "Gateway-G", "range": "vers:generic/<1.5"})
        self.assertEqual(exact["unsupported"], [])

    def test_ot03b_exact_label_rejects_a_conflicting_assessment(self):
        """A configuration that G labels with two statuses supports neither (exact label)."""
        from cei.scope import supports
        case = load_case(CASE01)
        mb1 = {"family": "Model-B", "version": "2.1", "attrs": {"retrofit": "none", "wireless": "absent"}}
        self.assertEqual(fidelity(case, "not_affected", mb1)["unsupported"], [])
        conflicting = copy.deepcopy(supports(case))
        conflicting.setdefault("affected", []).append(copy.deepcopy(mb1))
        verdict = fidelity(case, "not_affected", mb1, conflicting)
        self.assertTrue(verdict["unsupported"])
        self.assertTrue(verdict["understated"])

    def test_ot04_versionless_under_investigation_rejected(self):
        """The M-C statement without version 3.0 speaks about unassessed versions."""
        case = load_case(CASE01)
        verdict = fidelity(case, "under_investigation", {"family": "Model-C"})
        self.assertTrue(verdict["unassessed"])
        self.assertEqual(fidelity(case, "under_investigation",
                                  {"family": "Model-C", "version": "3.0"})["unsupported"], [])
        sel = select(case, POLICY, case.recipients["op_MC"], "csaf")
        self.assertEqual(sel.view["MC_id"], case.units["MC_id"].index("exact"))

    def test_relabelling_at_equal_caution_is_rejected(self):
        case = load_case(CASE02)
        verdict = fidelity(case, "not_affected", {"family": "Gateway-G", "version": "1.5"})
        self.assertTrue(verdict["relabelled"])


class ModelChanges(unittest.TestCase):
    def test_ot05_two_mb_statuses_are_separately_selectable(self):
        case = load_case(CASE01)
        both = _view(case, MB_id=2, MB_status=1, MB_cond=2, MB_just=1,
                     MBW_id=2, MBW_status=1, MBW_cond=2)
        self.assertEqual(view_errors(case, both), [])
        statuses = {c.claim: c.status for c in collect(case, both).claims if c.status}
        self.assertEqual(statuses, {"M-B": "not_affected", "M-B-W": "under_investigation"})
        # the under-investigation claim may not borrow the factory qualification
        borrowed = _view(case, MBW_id=2, MBW_status=1, MB_id=2, MB_status=1, MB_cond=2, MB_just=1)
        self.assertTrue(any(e.startswith("M-B-W:") for e in view_errors(case, borrowed)))

    def test_ot06_serializer_adds_no_unselected_identifier_or_title(self):
        case = load_case(CASE01)
        title = case.vulnerability["title"]
        vid = case.vulnerability["id"]
        without = _view(case, MB_id=2, MB_status=1, MB_cond=2, MB_just=1)
        with_id = {**without, "V_id": 1}
        for fmt in FORMATS:
            with self.subTest(fmt=fmt):
                text = json.dumps(render(case, without, fmt, "t"))
                self.assertNotIn(title, text)
                self.assertNotIn(vid, text)
                text = json.dumps(render(case, with_id, fmt, "t"))
                self.assertIn(vid, text)
                self.assertNotIn(title, text)

    def test_k3_rendered_documents_carry_no_withheld_value(self):
        """Mutation audit: withheld level values replaced by sentinels never reach a document."""
        case = load_case(CASE01)
        generic = _view(case, V_id=1, MA_id=1, MA_status=1, MA_cond=2, MA_fix=1, MA_workaround=1, MA_comp=1)
        for fmt in FORMATS:
            with self.subTest(fmt=fmt):
                self.assertEqual(audit.leaks(case, generic, fmt, "t", "AMBER"), [])
        # positive control: a renderer that read the withheld exact component level would be caught
        exact = {**generic, "MA_comp": 2}
        text = json.dumps(render(audit.withheld_case(case, generic), exact, "csaf", "t"), ensure_ascii=False)
        self.assertIn("WITHHELD-MA_comp", text)

    def test_vulnerability_identifier_is_obligatory_for_every_eligible_recipient(self):
        for path in sorted((ROOT / "cases").glob("*.json")):
            case = load_case(path)
            for rid, rec in case.recipients.items():
                if not POLICY.eligible(rec.role):
                    continue
                with self.subTest(case=case.id, recipient=rid):
                    self.assertEqual(bounds_for(case, POLICY, rec).lo["V_id"], 1)

    def test_ot07_cra_actively_exploited_creates_operator_obligations(self):
        case = load_case(CASE01)
        rec = case.recipients["op_MB"]
        plain = bounds_for(case, POLICY, rec)
        self.assertEqual(plain.lo["MB_status"], 0)
        exploited = replace(rec, phase="actively_exploited")
        b = bounds_for(case, POLICY, exploited)
        self.assertGreater(b.lo["MB_status"], 0)
        self.assertGreater(b.lo["MB_id"], 0)
        self.assertEqual(b.lo["MA_status"], 0)       # another product's claim is not obligated
        rec_a = replace(case.recipients["op_MA_nopatch"], phase="actively_exploited")
        ba = bounds_for(case, POLICY, rec_a)
        self.assertGreater(ba.lo["MA_fix"], 0)
        self.assertGreater(ba.lo["MA_workaround"], 0)
        run = PROCESS.run(case, rec_a)
        direct = select(case, POLICY, rec_a, "csaf")
        self.assertEqual((run.outcome, run.view), (direct.outcome, direct.view))
        self.assertEqual(run.outcome, "RELEASE")
        self.assertTrue(all(run.view[u] >= ba.lo[u] for u in run.view))
        self.assertEqual({u: v["o_x"] for u, v in run.data["unit_bounds"].items()}["MA_fix"], "min")

    def test_empty_notice_escalates(self):
        """D6: an operator whose installation no assessed claim covers gets no empty RELEASE."""
        case = load_case(CASE01)
        sel = select(case, POLICY, case.recipients["op_MB_v22"], "csaf")
        self.assertEqual(sel.outcome, "ESCALATE")
        self.assertIn("no assessed claim", sel.reason)
        run = PROCESS.run(case, case.recipients["op_MB_v22"])
        self.assertEqual((run.outcome, run.reason), (sel.outcome, sel.reason))

    def test_search_continues_to_larger_relevant_claim(self):
        case = load_case(CASE01)
        rec = replace(case.recipients["op_MB"], task_rules={
            "operator": [{"when": "always", "action": "contact_manufacturer"}]})
        # The ID alone is cheaper and preserves every decision. It is not releasable.
        self.assertTrue(Oracle(case, rec, "csaf").equivalent(_view(case, V_id=1)))
        sel = select(case, POLICY, rec, "csaf")
        self.assertEqual(sel.outcome, "RELEASE")
        self.assertTrue(RecipientTarget(case, rec).relevant_claims(sel.view))
        self.assertEqual(PROCESS.run(case, rec).view, sel.view)

    def test_irrelevant_status_cannot_satisfy_request(self):
        case = load_case(CASE01)
        rec = case.recipients["op_MB_v22"]
        v21 = _view(case, V_id=1, MB_id=2, MB_status=1, MB_cond=2, MB_just=1)
        self.assertFalse(view_errors(case, v21))
        self.assertTrue(Oracle(case, rec, "csaf").equivalent(v21))
        self.assertFalse(RecipientTarget(case, rec).relevant_claims(v21))
        self.assertEqual(select(case, POLICY, rec, "csaf").outcome, "ESCALATE")

    def test_source_range_can_cover_a_confirmed_unlisted_version(self):
        case = load_case(CASE02)
        rec = replace(case.recipients["op_G13"], sender_knowledge={
            "family": "Gateway-G", "version": "1.4", "versionConfirmed": True})
        states = recipient_contexts(case, rec)
        self.assertTrue(states)
        self.assertTrue(all(s["config"]["version"] == "1.4" for s in states))
        self.assertEqual(select(case, POLICY, rec, "csaf").outcome, "RELEASE")

    def test_unlisted_versions_represent_simultaneous_range_membership(self):
        data = json.loads(CASE02.read_text(encoding="utf-8"))
        # Add a second, narrower version predicate on a lower record level.
        unit = next(u for u in data["units"] if u["id"] == "G.id")
        original = unit["levels"][-1]
        narrow = copy.deepcopy(original)
        narrow["name"] = "narrow"
        narrow["value"]["range"] = "vers:generic/>1.2|<1.5"
        narrow["facts"] = original["facts"] + ["narrow_version"]
        unit["levels"].append(narrow)
        # Now the full G claim covers G13 but not G10; both intervals share
        # many unlisted versions. Neither interval is a singleton.
        case = _load(data)
        ranges = ["vers:generic/<1.5", "vers:generic/>1.2|<1.5"]
        states = recipient_contexts(case, case.recipients["op_G13"])
        patterns = {tuple(_applies({"family": "Gateway-G", "range": r}, s) for r in ranges)
                    for s in states if "range_memberships" in s["config"]}
        self.assertEqual(patterns, {("no", "no"), ("yes", "no"), ("yes", "yes")})

    def test_release_marking_is_rendered(self):
        case = load_case(CASE01)
        sel = select(case, POLICY, case.recipients["op_MB"], "csaf")
        doc = render(case, sel.view, "csaf", "op_MB", POLICY.marking("operator"))
        self.assertEqual(doc["document"]["distribution"]["tlp"]["label"], "AMBER")

    def test_contradictory_assessment_is_rejected_on_load(self):
        data = json.loads(CASE01.read_text(encoding="utf-8"))
        data["assessment"]["MB-1"] = "affected"
        with self.assertRaises(ValueError):
            _load(data)


if __name__ == "__main__":
    unittest.main()


class ReleaseStep(unittest.TestCase):
    def test_k2_bpmn_release_evaluates_the_marking_table(self):
        case = load_case(CASE01)
        for rid, expected in (("op_MB", "AMBER"), ("partner_MA", "AMBER"), ("csirt", "GREEN")):
            with self.subTest(recipient=rid):
                run = PROCESS.run(case, case.recipients[rid])
                self.assertEqual(run.outcome, "RELEASE")
                self.assertEqual(run.marking, expected)
                self.assertEqual(run.marking, POLICY.marking(case.recipients[rid].role))
