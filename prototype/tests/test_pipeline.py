"""Tests for the CDI demonstrator. Run from prototype/:  python -m unittest -v"""
from __future__ import annotations

import ast
import copy
from dataclasses import replace
import json
import unittest
from pathlib import Path

from cei.baselines import STRATEGIES, run_strategy
from cei.model import Policy, bounds_for, load_case, load_policy
from cei.render import FORMATS, render
from cei.decision import Oracle, canonical_decisions, decide as formatted_decide, recipient_contexts
from cei.engine import POLICY_DIR, DisclosureProcess, Services
from cei.select import brute_force, check_notice, select
from cei.validate import validate
from cei.view_core import view_errors
from consumer import documents, schema, soundness

ROOT = Path(__file__).resolve().parent.parent
CASES = sorted((ROOT / "cases").glob("*.json"))
POLICY = load_policy(POLICY_DIR)
PROCESS = DisclosureProcess()   # parses the BPMN with XSD validation and the three DMN files


def raw(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


class Optimality(unittest.TestCase):
    def test_cp_sat_matches_brute_force(self):
        for path in CASES:
            case = load_case(path)
            for rid, rec in case.recipients.items():
                for fmt in FORMATS:
                    with self.subTest(case=case.id, recipient=rid, fmt=fmt):
                        sel = select(case, POLICY, rec, fmt)
                        if sel.outcome != "RELEASE":
                            continue
                        ref = brute_force(case, POLICY, rec, fmt)
                        self.assertIsNotNone(ref)
                        self.assertEqual(sel.n_facts, ref[1])
                        self.assertEqual(sel.view, ref[0])


class FailureClasses(unittest.TestCase):
    """The three failing notices of Section 3.1 (F1-F3) and a swapped status."""

    def setUp(self):
        self.case = load_case(ROOT / "cases" / "case01_machine_variants.json")

    def view(self, **levels):
        v = {u: 0 for u in self.case.units}
        v.update(levels)
        return v

    def test_f1_everything_exceeds_the_operator_ceiling(self):
        rec = self.case.recipients["op_MA_nopatch"]
        b = bounds_for(self.case, POLICY, rec)
        everything = self.view(MA_id=1, MA_status=1, MA_cond=2, MA_fix=2, MA_workaround=1, MA_comp=2)
        self.assertTrue(any(everything[u] > b.hi[u] for u in everything))
        for fmt in FORMATS:
            sel = select(self.case, POLICY, rec, fmt)
            self.assertTrue(all(sel.view[u] <= b.hi[u] for u in sel.view))

    def test_f2_status_without_actions_changes_the_decision(self):
        from cei.decision import Oracle
        oracle = Oracle(self.case, self.case.recipients["op_MA_nopatch"], "csaf")
        finding = dict(MA_id=1, MA_status=1, MA_cond=2)
        self.assertFalse(oracle.equivalent(self.view(**finding)))
        self.assertFalse(oracle.equivalent(self.view(**finding, MA_fix=1)))   # cannot stop production
        self.assertTrue(oracle.equivalent(self.view(**finding, MA_fix=1, MA_workaround=1)))

    def test_f3_negative_claim_without_version_is_unsound(self):
        f3 = self.view(MB_id=1, MB_status=1, MB_cond=2, MB_just=1)
        report = validate(self.case, render(self.case, f3, "csaf", "op_MB"), "csaf")
        self.assertTrue(report.unsafe)

    def test_reference_decisions_do_not_depend_on_format(self):
        from cei.decision import Oracle
        for path in CASES:
            case = load_case(path)
            for rid, rec in case.recipients.items():
                with self.subTest(case=case.id, recipient=rid):
                    self.assertEqual(Oracle(case, rec, "csaf").reference, Oracle(case, rec, "cdx").reference)

    def test_dropping_a_condition_from_an_affected_claim_is_an_overclaim_and_changes_the_decision(self):
        """Section 3.3: the M-A claim with only the general condition asserts 'affected'
        for wireless-absent installations that were never assessed (G3, open world), and
        an operator who does not know the wireless setting no longer inspects it first (G2)."""
        from cei.decision import Oracle
        oracle = Oracle(self.case, self.case.recipients["op_MA_nopatch"], "csaf")
        view = self.view(MA_id=1, MA_status=1, MA_fix=1, MA_workaround=1)
        self.assertTrue(oracle.equivalent({**view, "MA_cond": 2}))
        self.assertFalse(oracle.equivalent({**view, "MA_cond": 1}))
        report = validate(self.case, render(self.case, {**view, "MA_cond": 1}, "csaf", "op_MA_nopatch"), "csaf")
        self.assertTrue(report.unsafe)
        exact = validate(self.case, render(self.case, {**view, "MA_cond": 2}, "csaf", "op_MA_nopatch"), "csaf")
        self.assertEqual(exact.unsafe, [])

    def test_swapped_status_is_rejected_at_equal_rank(self):
        case = load_case(ROOT / "cases" / "case02_gateway_panel.json")
        full = {u: len(unit.levels) for u, unit in case.units.items()}
        doc = render(case, full, "csaf", "csirt")
        groups = [g for v in doc.get("vulnerabilities", []) for g in [v.get("product_status", {})]]
        swapped = False
        for g in groups:
            if g.get("fixed"):
                g["known_not_affected"] = g.pop("fixed")
                swapped = True
        self.assertTrue(swapped)
        report = validate(case, doc, "csaf")
        self.assertTrue(any("status differs" in str(u[2]) for u in report.unsafe))


class StandardFields(unittest.TestCase):
    def test_conditions_are_visible_without_cei_metadata(self):
        """A reader that ignores x_generic_uris and cei:* properties still sees every
        scope condition: in the CSAF product name or the CycloneDX component description."""
        from cei.content import collect
        for path in CASES:
            case = load_case(path)
            for rid, rec in case.recipients.items():
                for fmt in FORMATS:
                    sel = select(case, POLICY, rec, fmt)
                    if sel.outcome != "RELEASE":
                        continue
                    doc = render(case, sel.view, fmt, rid)
                    text = json.dumps(_standard_text(doc, fmt))
                    for cc in collect(case, sel.view).claims:
                        for k, v in cc.attrs.items():
                            with self.subTest(case=case.id, recipient=rid, fmt=fmt, condition=k):
                                self.assertIn(f"{k}={v}", text)


def _standard_text(doc, fmt):
    """Product names (CSAF) or component names and descriptions (CycloneDX) only."""
    out = []
    def walk(node):
        if isinstance(node, dict):
            if fmt == "csaf" and "product_id" in node and "name" in node:
                out.append(node["name"])
            if fmt == "cdx" and "bom-ref" in node:
                out.extend([node.get("name", ""), node.get("description", "")])
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(doc)
    return out


class Soundness(unittest.TestCase):
    def test_sender_and_consumer_checks_agree(self):
        """The two independently written soundness checks flag the same documents."""
        for path in CASES:
            case, data = load_case(path), raw(path)
            for rid, rec in case.recipients.items():
                for fmt in FORMATS:
                    for strategy in STRATEGIES:
                        sel = run_strategy(strategy, case, POLICY, rec, fmt)
                        if sel.outcome != "RELEASE":
                            continue
                        doc = render(case, sel.view, fmt, rid)
                        sender = validate(case, doc, fmt)
                        reading = documents.read(doc, fmt)
                        consumer = soundness.fidelity(reading, data)
                        with self.subTest(case=case.id, recipient=rid, fmt=fmt, strategy=strategy):
                            self.assertEqual({r for r, _, _ in sender.unsafe if "status differs" not in str(_)},
                                             {u.split(":")[0] for u in consumer["unfaithful"]})
                            self.assertEqual(bool(sender.profile or sender.dangling), bool(reading.problems))

    def test_cei_releases_are_sound_valid_and_schema_conform(self):
        for path in CASES:
            case, data = load_case(path), raw(path)
            for rid, rec in case.recipients.items():
                for fmt in FORMATS:
                    sel = select(case, POLICY, rec, fmt)
                    if sel.outcome != "RELEASE":
                        continue
                    doc = render(case, sel.view, fmt, rid)
                    reading = documents.read(doc, fmt)
                    with self.subTest(case=case.id, recipient=rid, fmt=fmt):
                        self.assertEqual(soundness.fidelity(reading, data)["unfaithful"], [])
                        # The minimum VEX elements are part of G3, so the CSAF VEX
                        # profile tests (impact/action statement) hold as well.
                        self.assertEqual(reading.problems, [])
                        self.assertEqual(schema.errors(doc, fmt), [])

    def test_dropping_scope_widens_negative_claim(self):
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        view = case.empty_view()
        view.update({"MB_id": 2, "MB_status": 1, "MB_just": 1})
        for cond_level, expect_unsafe in ((0, True), (1, True), (2, False)):
            view["MB_cond"] = cond_level
            for fmt in FORMATS:
                with self.subTest(cond=cond_level, fmt=fmt):
                    report = validate(case, render(case, view, fmt, "t"), fmt)
                    self.assertEqual(bool(report.unsafe), expect_unsafe)

    def test_dropping_scope_of_positive_claim_is_a_rejected_overclaim(self):
        """OT03: 'affected' widened from <1.5 to the whole family also covers the fixed 1.5."""
        case = load_case(ROOT / "cases" / "case02_gateway_panel.json")
        view = case.empty_view()
        view.update({"G.id": 1, "G.status": 1, "G.fix": 1})  # family instead of range
        for fmt in FORMATS:
            report = validate(case, render(case, view, fmt, "t"), fmt)
            self.assertTrue(report.unsafe)
            self.assertTrue(report.imprecise)   # overstated: G15 is fixed
        self.assertTrue(any("not supported" in e for e in view_errors(case, view)))


class Outcomes(unittest.TestCase):
    def setUp(self):
        self.case = load_case(ROOT / "cases" / "case01_machine_variants.json")

    def test_ineligible_recipient_gets_no_release(self):
        self.assertEqual(select(self.case, POLICY, self.case.recipients["unverified"], "csaf").outcome, "NO_RELEASE")

    def test_narrow_permission_escalates(self):
        sel = select(self.case, POLICY, self.case.recipients["op_MB_basic"], "csaf")
        self.assertEqual(sel.outcome, "ESCALATE")
        self.assertIn("permissions exclude", sel.reason)

    def test_obligation_above_permission_escalates(self):
        policy = copy.deepcopy(POLICY)
        hit, rules = policy.tables["permission"]
        policy.tables["permission"] = (hit, [(["authority", "component_reference"], ["generic"])] + rules)
        sel = select(self.case, policy, self.case.recipients["csirt"], "csaf")
        self.assertEqual(sel.outcome, "ESCALATE")
        self.assertIn("obligation exceeds permission", sel.reason)

    def test_insufficient_assessment_escalates(self):
        """An affected product without any remediation leaves the operator without a decision."""
        data = raw(ROOT / "cases" / "case02_gateway_panel.json")
        data["units"] = [u for u in data["units"] if u["id"] not in ("G.fix", "G.workaround")]
        for r in data["recipients"]:
            r["checklist"] = [req for req in r["checklist"]
                              if not any(uid in ("G.fix", "G.workaround") for alt in req for uid, _ in alt)]
        tmp = ROOT / "tests" / "_tmp_case.json"
        tmp.write_text(json.dumps(data), encoding="utf-8")
        try:
            case = load_case(tmp)
            sel = select(case, POLICY, case.recipients["op_G13"], "cdx")
        finally:
            tmp.unlink()
        self.assertEqual(sel.outcome, "ESCALATE")
        self.assertIn("insufficient", sel.reason)

    def test_unknown_installation_escalates(self):
        rec = copy.deepcopy(self.case.recipients["op_MB"])
        rec.sender_knowledge = {"family": "Model-Z"}
        sel = select(self.case, POLICY, rec, "csaf")
        self.assertEqual(sel.outcome, "ESCALATE")
        self.assertIn("no configuration matches", sel.reason)

    def test_missing_assessment_is_rejected_on_load(self):
        data = raw(ROOT / "cases" / "case01_machine_variants.json")
        del data["assessment"]["MB-4"]
        tmp = ROOT / "tests" / "_tmp_case.json"
        tmp.write_text(json.dumps(data), encoding="utf-8")
        try:
            with self.assertRaises(ValueError):
                load_case(tmp)
        finally:
            tmp.unlink()

    def test_dangling_reference_is_reported(self):
        view = self.case.empty_view()
        view.update({"MB_status": 1})  # status without product identity
        for fmt in FORMATS:
            doc = render(self.case, view, fmt, "t")
            self.assertTrue(validate(self.case, doc, fmt).dangling)
            self.assertTrue(documents.read(doc, fmt).problems)

    def test_minimal_view_is_independent_of_exchange_format(self):
        rec = self.case.recipients["op_MB"]
        csaf = select(self.case, POLICY, rec, "csaf").view
        cdx = select(self.case, POLICY, rec, "cdx").view
        self.assertEqual(csaf, cdx)
        # the justification is the impact statement required for not_affected
        self.assertEqual(csaf["MB_just"], 1)


class DecisionEquivalence(unittest.TestCase):
    def test_actual_state_is_among_considered_states(self):
        """Each recipient's real installation is one the sender's decision model considers."""
        for path in CASES:
            case = load_case(path)
            for rid, rec in case.recipients.items():
                if rec.kind != "operator":
                    continue
                act = rec.actual
                states = recipient_contexts(case, rec)
                with self.subTest(case=case.id, recipient=rid):
                    self.assertTrue(any(s["config"]["id"] == act["config"]
                                        and s["known"] == frozenset(act["knownAttrs"])
                                        and s["canPatchNow"] == act["canPatchNow"] for s in states))

    def test_condition_on_affected_claim_is_kept_for_two_independent_reasons(self):
        """Dropping 'only if hardening is off' claims 'affected' for hardened panels that
        are assessed not_affected (G3) and turns 'inspect' into 'mitigate' (G2)."""
        case = load_case(ROOT / "cases" / "case02_gateway_panel.json")
        rec = case.recipients["op_H31_unknown"]
        for fmt in FORMATS:
            with self.subTest(fmt=fmt):
                view = select(case, POLICY, rec, fmt).view
                self.assertGreater(view["HA.cond"], 0)
                dropped = {**view, "HA.cond": 0}
                self.assertTrue(any(e.startswith("HA:") for e in view_errors(case, dropped)))
                self.assertFalse(Oracle(case, rec, fmt).equivalent(dropped))


class Minimality(unittest.TestCase):
    """The paper's M-A example (Section 3.4): what the operator and the partner receive."""

    def setUp(self):
        self.case = load_case(ROOT / "cases" / "case01_machine_variants.json")

    def released(self, view):
        return sorted(f"{u}:{self.case.units[u].levels[k - 1].name}" for u, k in view.items() if k)

    def test_operator_receives_status_condition_and_both_actions(self):
        for fmt in FORMATS:
            sel = select(self.case, POLICY, self.case.recipients["op_MA_nopatch"], fmt)
            self.assertEqual(self.released(sel.view), ["MA_cond:exact", "MA_fix:specific", "MA_id:exact",
                                                       "MA_status:stated", "MA_workaround:specific", "V_id:id"])

    def test_naming_the_cause_passes_but_is_not_minimal(self):
        """Step 0: the update described with its cause meets G1-G3 too, but reveals
        everything the selected notice reveals and one fact more."""
        from cei.decision import Oracle
        rec = self.case.recipients["op_MA_nopatch"]
        oracle = Oracle(self.case, rec, "csaf")
        base = {**self.case.empty_view(), "MA_id": 1, "MA_status": 1, "MA_cond": 2, "MA_fix": 1, "MA_workaround": 1}
        cause = {**base, "MA_fix": 2}
        for view in (base, cause):
            self.assertTrue(oracle.equivalent(view))
            self.assertEqual(check_notice(self.case, view, "csaf", rec.id)[1], [])
        self.assertLess(self.case.facts(base), self.case.facts(cause))
        self.assertEqual(self.case.facts(cause) - self.case.facts(base), {("M-A", "supplied_component_cause")})

    def test_levels_must_reveal_nested_facts(self):
        import tempfile
        data = raw(ROOT / "cases" / "case01_machine_variants.json")
        unit = next(u for u in data["units"] if len(u["levels"]) > 1)
        unit["levels"][1]["facts"] = unit["levels"][0]["facts"][:1]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(data, f)
        try:
            with self.assertRaises(ValueError):
                load_case(f.name)
        finally:
            Path(f.name).unlink()

    def test_partner_receives_exact_component_and_one_action_statement(self):
        """The partner needs the exact component; the affected claim carries one action
        statement (minimum VEX element), but not the optional second one."""
        views = []
        for fmt in FORMATS:
            sel = select(self.case, POLICY, self.case.recipients["partner_MA"], fmt)
            got = self.released(sel.view)
            self.assertIn("MA_comp:exact", got)
            self.assertEqual(sum(u.startswith(("MA_fix", "MA_workaround")) for u in got), 1)
            views.append(sel.view)
        self.assertEqual(views[0], views[1])


class Process(unittest.TestCase):
    """The executable BPMN process (SpiffWorkflow) against the direct composition of the same steps."""

    RELEASE_TRACE = ["start", "check_eligibility", "gw_eligible", "determine_reference", "gw_reference",
                     "determine_bounds", "gw_bounds", "select_view", "gw_view", "check_notice", "gw_notice",
                     "release_notice", "end_released"]

    def test_process_has_no_format_constraint(self):
        self.assertFalse(hasattr(PROCESS, "formats"))
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        recipient = case.recipients["op_MB"]
        abstract = PROCESS.run(case, recipient)
        legacy = PROCESS.run(case, recipient, "csaf")
        self.assertEqual((abstract.outcome, abstract.view), (legacy.outcome, legacy.view))

    def test_engine_equals_direct_selection(self):
        for path in CASES:
            case = load_case(path)
            for rid, rec in case.recipients.items():
                for fmt in FORMATS:
                    with self.subTest(case=case.id, recipient=rid, fmt=fmt):
                        run = PROCESS.run(case, rec, fmt)
                        sel = select(case, POLICY, rec, fmt)
                        self.assertEqual((run.outcome, run.view, run.n_facts, run.reason),
                                         (sel.outcome, sel.view, sel.n_facts, sel.reason))
                        if run.outcome == "RELEASE":
                            self.assertEqual(run.notice, run.view)

    def test_outbox_materializes_only_verified_evidence(self):
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        recipient = case.recipients["op_MB"]
        services = Services()
        run = PROCESS.run(case, recipient, services=services)
        self.assertEqual(run.outcome, "RELEASE")
        expected = [{"type": case.units[u].type, "value": case.units[u].level(k).value}
                    for u, k in run.view.items() if k > 0]
        self.assertEqual(services.outbox, [{"recipient": recipient.id,
                                            "marking": POLICY.marking(recipient.role), "facts": expected}])
        self.assertNotIn("view", services.outbox[0])

    def test_all_release_outboxes_equal_selected_evidence(self):
        """No selected case metadata or unselected record is added at release."""
        observed = 0
        for path in CASES:
            case = load_case(path)
            for recipient in case.recipients.values():
                services = Services()
                run = PROCESS.run(case, recipient, services=services)
                with self.subTest(case=case.id, recipient=recipient.id):
                    if run.outcome != "RELEASE":
                        self.assertEqual(services.outbox, [])
                        continue
                    observed += 1
                    expected = [
                        {"type": case.units[u].type, "value": case.units[u].level(k).value}
                        for u, k in run.view.items() if k > 0
                    ]
                    # the release step adds only the marking evaluated from policy/marking.dmn
                    self.assertEqual(services.outbox,
                                     [{"recipient": recipient.id, "marking": POLICY.marking(recipient.role),
                                       "facts": expected}])
                    self.assertEqual(set(services.outbox[0]), {"recipient", "marking", "facts"})
                    self.assertTrue(all(set(item) == {"type", "value"}
                                        for item in services.outbox[0]["facts"]))
                    self.assertEqual(run.n_facts, len(case.atomic_evidence(run.view)))
        self.assertGreater(observed, 0)

    def test_document_adapter_respects_case_task_rules(self):
        """Legacy document-based decisions may not silently ignore case D_r."""
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        rec = case.recipients["op_MA_nopatch"]
        changed = copy.deepcopy(case)
        changed.task_rules = copy.deepcopy(case.task_rules)
        changed.task_rules["operator"][1]["action"] = "contact_manufacturer"
        states = recipient_contexts(changed, rec)
        full = {u: len(unit.levels) for u, unit in changed.units.items()}
        doc = render(changed, full, "csaf", "t")
        actual = formatted_decide(doc, "csaf", rec, states, case=changed)
        self.assertEqual(actual, canonical_decisions(changed, rec, states))

    def test_status_with_no_modeled_scope_fails_closed(self):
        """A claimed status without assessment coverage is not vacuously sound."""
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        rec = case.recipients["op_MB"]
        run = PROCESS.run(case, rec)
        self.assertEqual(run.outcome, "RELEASE")
        invalid = copy.deepcopy(case)
        identity = invalid.units["MB_id"]
        replacement = replace(identity.levels[-1], value={"family": "Unknown model",
                                                         "version": "2.1"})
        invalid.units["MB_id"] = replace(identity,
                                        levels=(*identity.levels[:-1], replacement))
        errors = view_errors(invalid, run.view)
        self.assertTrue(any("not supported" in e for e in errors), errors)

    def test_bpmn_uses_supplied_recipient_knowledge_for_g2(self):
        """Changing sender knowledge must change the actual BPMN G2 contexts."""
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        original = case.recipients["op_MB"]
        changed = replace(original, sender_knowledge={**original.sender_knowledge,
                                                    "versionConfirmed": False})
        assert case.recipients["op_MB"].sender_knowledge["versionConfirmed"] is True
        baseline = PROCESS.run(case, original)
        current = PROCESS.run(case, changed)
        direct = select(case, POLICY, changed, "csaf")
        # modeled configurations plus the unlisted installations of the open world
        self.assertEqual(baseline.data["reference"]["contexts"], 48)
        # without confirmation: listed versions plus one unlisted version (K1)
        self.assertEqual(current.data["reference"]["contexts"], 144)
        self.assertEqual((current.outcome, current.view),
                         (direct.outcome, direct.view))

    def test_bpmn_uses_supplied_role_and_new_recipient_profile(self):
        """Recipient roles/profiles are inputs; the case is not a fixed recipient registry."""
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        original = case.recipients["op_MB"]
        restricted = replace(original, role="operator_basic")
        run = PROCESS.run(case, restricted)
        direct = select(case, POLICY, restricted, "csaf")
        self.assertEqual((run.outcome, run.view), (direct.outcome, direct.view))
        self.assertEqual(run.outcome, "ESCALATE")
        new_recipient = replace(original, id="external_operator")
        self.assertNotIn(new_recipient.id, case.recipients)
        outcome = PROCESS.run(case, new_recipient)
        expected = select(case, POLICY, new_recipient, "csaf")
        self.assertEqual((outcome.outcome, outcome.view),
                         (expected.outcome, expected.view))
        self.assertEqual(outcome.outcome, "RELEASE")

    def test_task_model_is_input_and_changes_g2(self):
        """D_r can change without editing Python or the BPMN/DMN process."""
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        rec = case.recipients["op_MA_nopatch"]
        before = Oracle(case, rec, "csaf").reference
        changed = copy.deepcopy(case)
        rules = copy.deepcopy(changed.task_rules)
        rules["operator"][1]["action"] = "contact_manufacturer"
        changed.task_rules = rules
        after = Oracle(changed, changed.recipients[rec.id], "csaf").reference
        self.assertNotEqual(before, after)
        run = PROCESS.run(changed, changed.recipients[rec.id])
        direct = select(changed, POLICY, changed.recipients[rec.id], "csaf")
        self.assertEqual((run.outcome, run.view), (direct.outcome, direct.view))

    def test_atomic_evidence_mapping_preserves_fact_count_and_inclusion(self):
        """A selected record level is expanded into distinct evidence atoms."""
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        unit = case.units["MB_id"]
        family = {**case.empty_view(), "MB_id": unit.index("family")}
        exact = {**case.empty_view(), "MB_id": unit.index("exact")}
        self.assertEqual(case.atomic_evidence(family), {("M-B", "family")})
        self.assertEqual(case.atomic_evidence(exact), {("M-B", "family"), ("M-B", "version")})
        self.assertLess(case.atomic_evidence(family), case.atomic_evidence(exact))
        self.assertEqual(case.n_facts(exact), 2)
        self.assertTrue(case.atomic_evidence(exact) <= case.evidence_universe())

    def test_engine_dmn_bounds_equal_policy_evaluator(self):
        """SpiffWorkflow's DMN engine and cei.model.Policy read the same tables identically."""
        for path in CASES:
            case = load_case(path)
            for rid, rec in case.recipients.items():
                if not POLICY.eligible(rec.role):
                    continue
                run = PROCESS.run(case, rec, "csaf")
                ub = run.data["unit_bounds"]
                b = bounds_for(case, POLICY, rec)
                with self.subTest(case=case.id, recipient=rid):
                    self.assertEqual({u: case.units[u].index(v["a_x"]) for u, v in ub.items()}, b.hi)
                    self.assertEqual({u: case.units[u].index(v["o_x"]) for u, v in ub.items()}, b.lo)

    def test_release_follows_the_steps_in_order(self):
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        run = PROCESS.run(case, case.recipients["op_MA_nopatch"], "csaf")
        self.assertEqual(run.trace, self.RELEASE_TRACE)

    def test_every_end_event_is_reachable(self):
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        runs = {}
        runs["no_release"] = PROCESS.run(case, case.recipients["unverified"], "csaf")
        unknown = copy.deepcopy(case)
        unknown.recipients["op_MB"].sender_knowledge = {"family": "Model-Z"}
        runs["reference"] = PROCESS.run(unknown, unknown.recipients["op_MB"], "csaf")
        runs["view"] = PROCESS.run(case, case.recipients["op_MB_basic"], "csaf")

        class Faulty(Services):            # an independent G3 verification fault prevents release
            def cei_check_notice(self, case_id, recipient_id, view):
                return {"valid": False, "problems": ["injected fault"], "notice": None}
        runs["notice"] = PROCESS.run(case, case.recipients["op_MB"], "csaf", services=Faulty())

        tmp = ROOT / "tests" / "_tmp_policy"
        tmp.mkdir(exist_ok=True)
        try:
            for f in POLICY_DIR.glob("*.dmn"):
                text = f.read_text(encoding="utf-8")
                if f.name == "permission.dmn":   # authority may only see a generic component reference
                    first = text.index('<rule id="permission_r1">')
                    text = (text[:first] + '<rule id="permission_r0"><inputEntry id="permission_r0_i0"><text>'
                            '&quot;authority&quot;</text></inputEntry><inputEntry id="permission_r0_i1"><text>'
                            '&quot;component_reference&quot;</text></inputEntry><outputEntry id="permission_r0_o">'
                            '<text>&quot;generic&quot;</text></outputEntry></rule>\n      ' + text[first:])
                (tmp / f.name).write_text(text, encoding="utf-8")
            runs["bounds"] = DisclosureProcess(policy_dir=tmp).run(case, case.recipients["csirt"], "csaf")
        finally:
            for f in tmp.glob("*"):
                f.unlink()
            tmp.rmdir()

        self.assertEqual(runs["no_release"].outcome, "NO_RELEASE")
        self.assertEqual(runs["no_release"].trace[-1], "end_no_release")
        for gateway, needle in (("reference", "no configuration matches"), ("bounds", "obligation exceeds"),
                                ("view", "permissions exclude"), ("notice", "injected fault")):
            with self.subTest(gateway=gateway):
                run = runs[gateway]
                self.assertEqual(run.outcome, "ESCALATE")
                self.assertIn(needle, run.reason)
                self.assertEqual(run.trace[-4:], [f"gw_{gateway}", "gw_escalate", "review_case", "end_escalated"])
                self.assertNotIn("release_notice", run.trace)


class Schemas(unittest.TestCase):
    def test_schema_validation_is_not_vacuous(self):
        case = load_case(ROOT / "cases" / "case01_machine_variants.json")
        view = select(case, POLICY, case.recipients["op_MB"], "csaf").view
        csaf = render(case, view, "csaf", "t")
        del csaf["document"]["csaf_version"]
        self.assertTrue(schema.errors(csaf, "csaf"))
        cdx = render(case, view, "cdx", "t")
        cdx["components"][0]["type"] = "machine"  # not in the component type enum
        self.assertTrue(schema.errors(cdx, "cdx"))


class Independence(unittest.TestCase):
    def test_consumer_does_not_import_cei(self):
        for path in (ROOT / "consumer").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                for name in names:
                    with self.subTest(file=path.name, module=name):
                        self.assertFalse(name == "cei" or name.startswith("cei."))



class CrossDomainGenerality(unittest.TestCase):
    """A distinct software setting must run using the unchanged process and DMN rules."""

    def test_software_case_executes_same_process_for_both_formats(self):
        case = load_case(ROOT / "cases" / "case03_software_supply_chain.json")
        self.assertTrue(case.units and case.recipients)
        for rec in case.recipients.values():
            for fmt in FORMATS:
                with self.subTest(recipient=rec.id, format=fmt):
                    workflow = PROCESS.run(case, rec, fmt)
                    direct = select(case, POLICY, rec, fmt)
                    self.assertEqual((workflow.outcome, workflow.view, workflow.n_facts, workflow.reason),
                                     (direct.outcome, direct.view, direct.n_facts, direct.reason))
                    self.assertIn(workflow.trace[-1], ("end_released", "end_escalated", "end_no_release"))
                    if workflow.outcome == "RELEASE":
                        doc = render(case, workflow.view, fmt, rec.id)
                        self.assertEqual(schema.errors(doc, fmt), [])
                        self.assertEqual(validate(case, doc, fmt).unsafe, [])

    def test_software_negative_claim_requires_qualified_scope(self):
        case = load_case(ROOT / "cases" / "case03_software_supply_chain.json")
        for fmt in FORMATS:
            view = case.empty_view()
            view.update({"W.id": 2, "W.status": 1, "W.just": 1})
            with self.subTest(fmt=fmt):
                self.assertTrue(validate(case, render(case, view, fmt, "probe"), fmt).unsafe)
                view["W.condition"] = 2
                self.assertFalse(validate(case, render(case, view, fmt, "probe"), fmt).unsafe)

    def test_software_policy_is_reused_without_new_roles(self):
        case = load_case(ROOT / "cases" / "case03_software_supply_chain.json")
        for rec in case.recipients.values():
            if POLICY.eligible(rec.role):
                for unit in case.units.values():
                    self.assertLessEqual(POLICY.min_index(rec.role, unit),
                                         len(unit.levels))
                    self.assertLessEqual(POLICY.max_index(rec.role, unit),
                                         len(unit.levels))

if __name__ == "__main__":
    unittest.main()
