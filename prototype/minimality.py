"""Minimality of the selected views (Section 5).

For each eligible recipient in the machine running example, enumerate feasible
views under G1--G3 (without output-format constraints) and collect the
sets of facts they reveal. A fact set is minimal if no feasible view reveals a
strict subset of it. The script checks that the selected view reveals a
minimal fact set and reports whether that set is the only minimal one. If it
is, every rule that prefers revealing less selects the same facts; if not, the
alternatives are listed, since choosing between them is a policy decision.

Usage:  python minimality.py
"""
import glob
import itertools

from cei.decision import Oracle
from cei.model import bounds_for, load_case, load_policy
from cei.select import _closed, check_notice, select
from cei.view_core import has_status_claim


def feasible_views(case, recipient, fmt, bounds):
    oracle = Oracle(case, recipient, fmt)
    units = list(case.units)
    ranges = [range(bounds.lo[u], bounds.hi[u] + 1) for u in units]
    for combo in itertools.product(*ranges):
        view = dict(zip(units, combo))
        if not _closed(case, view) or not oracle.equivalent(view):
            continue
        if check_notice(case, view, fmt, recipient.id)[1]:
            continue
        if not has_status_claim(case, view):
            continue  # an empty notice is escalated, not released
        yield view


def released(view):
    return "+".join(sorted(u for u, k in view.items() if k)) or "-"


def main():
    policy = load_policy("policy/")
    total = unique = 0
    for path in ["cases/case01_machine_variants.json"]:
        case = load_case(path)
        for rid, recipient in case.recipients.items():
            if not policy.eligible(recipient.role):
                continue
            for fmt in ("csaf",):  # legacy argument: format-independent CEI view
                sel = select(case, policy, recipient, fmt)
                if sel.outcome != "RELEASE":
                    print(f"{case.id:7} {rid:16} {fmt:5} escalated: {sel.reason}")
                    continue
                views = list(feasible_views(case, recipient, fmt, bounds_for(case, policy, recipient)))
                by_facts = {}
                for v in views:
                    by_facts.setdefault(frozenset(case.facts(v)), v)
                minimal = [s for s in by_facts if not any(t < s for t in by_facts)]
                chosen = frozenset(case.facts(sel.view))
                assert chosen in minimal, (case.id, rid, fmt)
                total += 1
                if len(minimal) == 1:
                    unique += 1
                    kind = "unique"
                else:
                    kind = "alternatives: " + "; ".join(
                        f"{released(by_facts[s])} ({len(s)} facts)" for s in sorted(minimal, key=len))
                print(f"{case.id:7} {rid:16} {fmt:5} feasible={len(views):5} {kind}")
    print(f"\nreleases: {total}; selected view minimal: {total}; unique minimal fact set: {unique}")


if __name__ == "__main__":
    main()
