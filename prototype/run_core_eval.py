"""Focused technical regression of CDI Problem 1 (G1--G3, F1--F3, minimality).

Run from prototype/: python run_core_eval.py
The evidence, policies and decisions are synthetic. This is not independent
validation of vulnerability assessments or recipient behavior.
"""
from dataclasses import replace

from cei.decision import Oracle, recipient_contexts
from cei.engine import DisclosureProcess
from cei.model import bounds_for, load_case, load_policy
from cei.select import brute_force, select
from cei.view_core import view_errors


def main():
    case = load_case("cases/case01_machine_variants.json")
    policy = load_policy("policy/")
    process = DisclosureProcess()
    checked = released = escalated = excluded = 0
    views = {}

    for rid, recipient in case.recipients.items():
        outcome = process.run(case, recipient, "csaf")
        direct = select(case, policy, recipient, "csaf")
        assert outcome.outcome == direct.outcome, (rid, "BPMN/direct mismatch")
        assert outcome.view == direct.view, (rid, "BPMN/direct view mismatch")
        if outcome.outcome == "NO_RELEASE":
            assert not policy.eligible(recipient.role)
            excluded += 1
            continue
        if outcome.outcome == "ESCALATE":
            assert direct.outcome == "ESCALATE"
            escalated += 1
            continue
        assert outcome.outcome == "RELEASE"
        v = outcome.view
        assert v is not None
        bounds = bounds_for(case, policy, recipient)
        assert all(bounds.lo[u] <= v[u] <= bounds.hi[u] for u in case.units), (rid, "E1")
        oracle = Oracle(case, recipient, "csaf")
        assert oracle.equivalent(v), (rid, "E2")
        assert not view_errors(case, v), (rid, "E3", view_errors(case, v))
        # Brute-force reference examines all bounded level assignments.
        independent = brute_force(case, policy, recipient, "csaf")
        assert independent is not None
        assert case.n_facts(v) == independent[1], (rid, "minimality")
        checked += 1
        released += 1
        views[rid] = v

    # F1: add the forbidden supplier-component identification.
    ma = case.recipients["op_MA_patch"]
    f1 = dict(views[ma.id])
    f1["MA_comp"] = len(case.units["MA_comp"].levels)
    assert f1["MA_comp"] > bounds_for(case, policy, ma).hi["MA_comp"], "F1 missed"

    # F2: omit both M-A actions; the recipient cannot choose an action.
    f2 = dict(views[ma.id])
    f2["MA_fix"] = 0
    f2["MA_workaround"] = 0
    assert not Oracle(case, ma, "csaf").equivalent(f2), "F2 missed"

    # F3: remove M-B negative finding's version and wireless qualification.
    mb = case.recipients["op_MB"]
    f3 = dict(views[mb.id])
    f3["MB_id"] = case.units["MB_id"].index("family")
    assert view_errors(case, f3), "F3 missed (version)"
    f3 = dict(views[mb.id])
    f3["MB_cond"] = case.units["MB_cond"].index("general")
    assert view_errors(case, f3), "F3 missed (condition)"

    # Missing explicit version confirmation must NOT be treated as installed.
    mb_unconfirmed = replace(mb, sender_knowledge={k: v for k, v in mb.sender_knowledge.items()
                                                  if k != "versionConfirmed"})
    assert "MB-3" in {s["config"]["id"] for s in recipient_contexts(case, mb_unconfirmed)}
    # A legacy format argument must not affect selection or the BPMN process.
    alternate = process.run(case, mb, "not-an-exchange-format")
    assert alternate.outcome == "RELEASE" and alternate.view == views[mb.id]

    # The manufacturer knows the delivered version, not necessarily installed.
    changed = replace(mb, sender_knowledge={**mb.sender_knowledge, "versionConfirmed": False})
    possible = {s["config"]["id"] for s in recipient_contexts(case, changed)}
    assert {"MB-1", "MB-2", "MB-3", "MB-4"} <= possible, possible
    assert case.assessment["MB-2"] == "not_assessed"
    assert case.assessment["MB-3"] == "not_assessed"
    # A new recipient context is handled by the SAME G1--G3 selector.
    changed_result = select(case, policy, changed, "csaf")
    assert changed_result.outcome == "RELEASE", changed_result.reason
    assert Oracle(case, changed, "csaf").equivalent(changed_result.view)
    assert not view_errors(case, changed_result.view)
    changed_ref = brute_force(case, policy, changed, "csaf")
    assert changed_ref is not None
    assert case.n_facts(changed_result.view) == changed_ref[1]
    print(f"PASS: {checked} views checked for E1/E2/E3 and minimality; "
          f"{released} RELEASE, {escalated} ESCALATE, {excluded} NO_RELEASE; "
          "F1-F3 and post-delivery uncertainty checked.")


if __name__ == "__main__":
    main()
