#!/usr/bin/env python3
"""End-to-end synthetic evaluation for Chapter 5 (replaces run_ablation_reuse.py).

Run from prototype/:   python evaluation/run_evaluation.py --out out_eval

Produces, from the three synthetic cases and nothing else:
  results.csv              every request x format x strategy (run_eval.evaluate)
  manifest.csv             one row per request: contexts, outcome, facts, candidates, time
  strategies_csaf.csv      Table "strategies" (CSAF cross-section; selection is format-independent)
  paired.csv               fact counts for CEI and comparison strategies by request
  matched_strategies.csv   coverage and correctness on all/jointly released requests
  summary.json / summary.md

Every number in Chapter 5 is read from summary.json. Decision correctness is
judged by the independent consumer (package ``consumer``) against the
annotated expected decisions; fidelity by the consumer's open-world check.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import run_eval  # noqa: E402
from cei.baselines import STRATEGIES  # noqa: E402
from cei.decision import Oracle, RecipientTarget, canonical_decisions, recipient_contexts  # noqa: E402
from cei.engine import POLICY_DIR  # noqa: E402
from cei.model import bounds_for, load_case, load_policy  # noqa: E402
from cei.scope import supports  # noqa: E402
from cei.select import _views_at, claim_tables, select  # noqa: E402
from cei.view_core import view_errors  # noqa: E402


def _int(x):
    return int(x) if str(x) not in ("", "None") else 0


def strategy_table(rows):
    csaf = [r for r in rows if r["format"] == "csaf"]
    out = []
    for strategy in STRATEGIES:
        g = [r for r in csaf if r["strategy"] == strategy]
        rel = [r for r in g if r["outcome"] == "RELEASE"]
        judged = [r for r in rel if r["expected"] != "n/a"]
        out.append({
            "strategy": strategy,
            "requests": len(g),
            "release": len(rel),
            "escalate": sum(r["outcome"] == "ESCALATE" for r in g),
            "no_release": sum(r["outcome"] == "NO_RELEASE" for r in g),
            "facts_total": sum(_int(r["facts"]) for r in rel),
            "facts_mean": round(statistics.mean(_int(r["facts"]) for r in rel), 2) if rel else None,
            "decisions_judged": len(judged),
            "decisions_wrong": sum(r["decision_ok"] is False or r["decision_ok"] == "False" for r in judged),
            "unfaithful_statements": sum(_int(r["unfaithful"]) for r in rel),
            "understated": sum(_int(r["understated"]) for r in rel),
            "overstated": sum(_int(r["overstated"]) for r in rel),
            "relabelled": sum(_int(r["relabelled"]) for r in rel),
            "unassessed_coverage": sum(_int(r["unassessed"]) for r in rel),
            "closed_world_unsafe": sum(_int(r["unsafe"]) for r in rel),
            "vex_profile_problems": sum(_int(r["format_problems"]) for r in rel),
            "permission_violations": sum(_int(r["auth_violations"]) for r in rel),
            "obligation_violations": sum(_int(r["obligation_violations"]) for r in rel),
            "payload_leaks": sum(_int(r["leaks"]) for r in rel),
            "sensitive_units": sum(len(r["sensitive_units"].split()) for r in rel),
        })
    return out


def paired(rows):
    csaf = {(r["case"], r["recipient"], r["strategy"]): r for r in rows if r["format"] == "csaf"}
    out = []
    for (case, rid, strategy), r in sorted(csaf.items()):
        if strategy != "CEI" or r["outcome"] != "RELEASE":
            continue
        rec = {"case": case, "recipient": rid, "cei_facts": _int(r["facts"]),
               "cei_units": len(r["released_units"].split())}
        for base in ("PERMITTED_MAX", "TEMPLATE", "QUALIFIED_TEMPLATE", "CEI_CHECKLIST"):
            b = csaf[(case, rid, base)]
            rec[f"{base.lower()}_facts"] = _int(b["facts"]) if b["outcome"] == "RELEASE" else None
            rec[f"{base.lower()}_units"] = len(b["released_units"].split()) if b["outcome"] == "RELEASE" else None
        out.append(rec)
    return out


def view_from_result(case, row):
    view = case.empty_view()
    for item in row["released_units"].split():
        uid, level = item.rsplit(":", 1)
        view[uid] = case.units[uid].index(level)
    return view


def operator_context_results(rows):
    """Modeled decisions across all possible contexts of each released operator notice.

    The display reports these separately from the independent consumer score for
    one annotated installation per request. Contexts within a request are paired.
    """
    results = []
    cases = {}
    for path in sorted((ROOT / "cases").glob("*.json")):
        case = load_case(path)
        cases[case.id] = case
    by_request = {}
    for row in rows:
        if row["format"] != "csaf" or row["outcome"] != "RELEASE":
            continue
        case = cases[row["case"]]
        recipient = case.recipients[row["recipient"]]
        if recipient.kind != "operator":
            continue
        key = case.id, recipient.id
        if key not in by_request:
            states = recipient_contexts(case, recipient)
            by_request[key] = states, canonical_decisions(case, recipient, states)
        states, reference = by_request[key]
        observed = canonical_decisions(case, recipient, states, view_from_result(case, row))
        results.append({"case": case.id, "recipient": recipient.id, "strategy": row["strategy"],
                        "contexts": len(states), "decision_changes": sum(a != b for a, b in zip(reference, observed))})
    return results


def matched_strategies(rows, operator_results):
    """Coverage on every request; safety, decision and fact counts on exactly the same releases."""
    cases = {case.id: case for case in map(load_case, (ROOT / "cases").glob("*.json"))}
    records = {(r["case"], r["recipient"], r["strategy"]): r for r in rows if r["format"] == "csaf"}
    contexts = {(r["case"], r["recipient"], r["strategy"]): r for r in operator_results}
    requests = sorted((c, rid) for c, rid, name in records if name == "CEI")
    out = []
    for name in ("PERMITTED_MAX", "TEMPLATE", "QUALIFIED_TEMPLATE", "CEI_CHECKLIST"):
        pairs = [(records[c, rid, "CEI"], records[c, rid, name]) for c, rid in requests]
        jointly = [(a, b) for a, b in pairs if a["outcome"] == b["outcome"] == "RELEASE"]
        entry = {"comparator": name, "requests": len(pairs), "joint_releases": len(jointly)}
        for index, side in enumerate(("cei", "comparator")):
            all_rows = [pair[index] for pair in pairs]
            shared = [pair[index] for pair in jointly]
            judged = [r for r in shared if r["expected"] != "n/a"]
            operator_keys = [(r["case"], r["recipient"], r["strategy"]) for r in shared]
            operators = [contexts[k] for k in operator_keys if k in contexts]
            entry[f"{side}_operator_contexts"] = sum(r["contexts"] for r in operators)
            entry[f"{side}_changed_decisions_across_contexts"] = sum(r["decision_changes"] for r in operators)
            entry[f"{side}_operator_profiles"] = len(operators)
            entry[f"{side}_profiles_with_changed_decisions"] = sum(r["decision_changes"] > 0 for r in operators)
            for outcome in ("RELEASE", "ESCALATE", "NO_RELEASE"):
                entry[f"{side}_{outcome.lower()}"] = sum(r["outcome"] == outcome for r in all_rows)
            entry[f"{side}_only"] = " ".join(
                f"{pair[index]['case']}/{pair[index]['recipient']}" for pair in pairs
                if pair[index]["outcome"] == "RELEASE" and pair[1 - index]["outcome"] != "RELEASE")
            entry[f"{side}_facts"] = sum(_int(r["facts"]) for r in shared)
            entry[f"{side}_judged"] = len(judged)
            entry[f"{side}_wrong"] = sum(r["decision_ok"] in (False, "False") for r in judged)
            entry[f"{side}_unfaithful"] = sum(_int(r["unfaithful"]) for r in shared)
        differences = [_int(b["facts"]) - _int(a["facts"]) for a, b in jointly]
        entry["cei_fewer_facts"] = sum(d > 0 for d in differences)
        entry["equal_fact_count"] = differences.count(0)
        entry["cei_more_facts"] = sum(d < 0 for d in differences)
        subset = equal = superset = 0
        for cei_row, other in jointly:
            case = cases[cei_row["case"]]
            left = case.atomic_evidence(view_from_result(case, cei_row))
            right = case.atomic_evidence(view_from_result(case, other))
            subset += left < right
            equal += left == right
            superset += left > right
        entry.update(cei_proper_subset=subset, identical_atom_sets=equal,
                     cei_proper_superset=superset, incomparable_atom_sets=len(jointly) - subset - equal - superset)
        out.append(entry)
    return out


def reduction(pairs, base, key):
    p = [x for x in pairs if x[f"{base}_{key}"] is not None]
    n = sum(x[f"{base}_{key}"] for x in p)
    c = sum(x[f"cei_{key}"] for x in p)
    return {"pairs": len(p), "baseline": n, "cei": c, "reduction": round(1 - c / n, 4) if n else None}


def per_request(policy):
    """Manifest, tie counts and the choice of the reference decision (Review 5.5e)."""
    manifest, ties, reference = [], [], []
    for path in sorted((ROOT / "cases").glob("*.json")):
        case = load_case(path)
        support = supports(case)
        for rid, rec in case.recipients.items():
            eligible = policy.eligible(rec.role)
            t0 = time.perf_counter()
            sel = select(case, policy, rec, None)
            elapsed = (time.perf_counter() - t0) * 1000
            manifest.append({
                "case": case.id, "recipient": rid, "role": rec.role, "task_kind": rec.kind,
                "configurations_listed": len(case.configurations), "eligible": eligible,
                "contexts_listed_only": len(recipient_contexts(case, rec, open_world=False)) if eligible else 0,
                "contexts": len(recipient_contexts(case, rec)) if eligible else 0,
                "outcome": sel.outcome, "reason": sel.reason, "facts": sel.n_facts,
                "candidates": sel.candidates, "elapsed_ms": round(elapsed, 1)})
            if sel.outcome == "RELEASE":
                b = bounds_for(case, policy, rec)
                oracle = Oracle(case, rec, None)
                tables = claim_tables(case, None)
                views = _views_at(case, b.lo, b.hi, tables, None, sel.n_facts)
                target = RecipientTarget(case, rec)
                feasible = [v for v in views if target.relevant_claims(v) and oracle.equivalent(v)
                            and not view_errors(case, v, support)]
                ties.append({"case": case.id, "recipient": rid, "minimal_views": len(feasible)})
            if eligible and rec.kind == "operator":
                b = bounds_for(case, policy, rec)
                oracle = Oracle(case, rec, None)
                if oracle.states:
                    at_permission = canonical_decisions(case, rec, oracle.states, dict(b.hi))
                    differs = sum(x != y for x, y in zip(at_permission, oracle.reference))
                    reference.append({"case": case.id, "recipient": rid, "contexts": len(oracle.states),
                                      "contexts_where_D(A_r)_differs_from_D(G)": differs,
                                      "outcome": sel.outcome})
    return manifest, ties, reference


def write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "out_eval")
    out = ap.parse_args().out
    out.mkdir(parents=True, exist_ok=True)
    policy = load_policy(POLICY_DIR)
    rows = run_eval.evaluate(out)
    with (out / "results.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=run_eval.FIELDS)
        w.writeheader()
        w.writerows(rows)
    table = strategy_table(rows)
    write_csv(out / "strategies_csaf.csv", table)
    op_contexts = operator_context_results(rows)
    write_csv(out / "operator_contexts.csv", op_contexts)
    matches = matched_strategies(rows, op_contexts)
    write_csv(out / "matched_strategies.csv", matches)
    pairs = paired(rows)
    write_csv(out / "paired.csv", pairs)
    manifest, ties, reference = per_request(policy)
    write_csv(out / "manifest.csv", manifest)
    write_csv(out / "ties.csv", ties)
    write_csv(out / "reference_choice.csv", reference)
    times = [m["elapsed_ms"] for m in manifest if m["eligible"]]
    summary = {
        "requests": len(manifest),
        "requests_per_case": {c: sum(m["case"] == c for m in manifest) for c in sorted({m["case"] for m in manifest})},
        "configurations_listed": {c: next(m["configurations_listed"] for m in manifest if m["case"] == c)
                                  for c in sorted({m["case"] for m in manifest})},
        "contexts_total": sum(m["contexts"] for m in manifest),
        "contexts_listed_only_total": sum(m["contexts_listed_only"] for m in manifest),
        "contexts_per_case": {c: sum(m["contexts"] for m in manifest if m["case"] == c)
                              for c in sorted({m["case"] for m in manifest})},
        "candidates_total": sum(m["candidates"] for m in manifest),
        "payload_audit": {"documents": sum(r["outcome"] == "RELEASE" for r in rows),
                          "documents_with_leaks": sum(r["outcome"] == "RELEASE" and _int(r["leaks"]) > 0 for r in rows)},
        "outcomes": {o: sum(m["outcome"] == o for m in manifest) for o in ("RELEASE", "ESCALATE", "NO_RELEASE")},
        "escalation_reasons": sorted({f"{m['recipient']}: {m['reason']}" for m in manifest if m["outcome"] == "ESCALATE"}),
        "selection_ms": {"median": round(statistics.median(times), 1), "max": round(max(times), 1)},
        "strategies_csaf": table,
        "matched_strategies": matches,
        "reduction_vs_permitted_max_atoms": reduction(pairs, "permitted_max", "facts"),
        "reduction_vs_permitted_max_records": reduction(pairs, "permitted_max", "units"),
        "reduction_vs_template_atoms": reduction(pairs, "template", "facts"),
        "reduction_vs_template_records": reduction(pairs, "template", "units"),
        "ties": {"releases": len(ties), "unique_minimal_view": sum(t["minimal_views"] == 1 for t in ties),
                 "max_minimal_views": max(t["minimal_views"] for t in ties)},
        "reference_choice": {"operators": len(reference),
                             "operators_where_D(A_r)_differs": sum(r["contexts_where_D(A_r)_differs_from_D(G)"] > 0
                                                                for r in reference)},
        "note": "Synthetic cases; decisions judged by the independent consumer against annotated expectations; "
                "fidelity by the consumer's open-world check. Not evidence about real recipients.",
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    md = ["# Synthetic evaluation summary", "", summary["note"], "",
          "| Strategy | Rel. | Esc. | Facts | Wrong dec. | Unfaithful | Under | Over | Unassessed | VEX problems | Perm. viol. |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for t in table:
        md.append(f"| {t['strategy']} | {t['release']} | {t['escalate']} | {t['facts_total']} | {t['decisions_wrong']}/"
                  f"{t['decisions_judged']} | {t['unfaithful_statements']} | {t['understated']} | {t['overstated']} | "
                  f"{t['unassessed_coverage']} | {t['vex_profile_problems']} | {t['permission_violations']} |")
    md += ["", "## Same-request comparisons", "",
           "Facts, wrong decisions and unfaithful statements use only jointly released requests. "
           "Ungraded authority decisions are excluded from the decision denominator.", "",
           "| Comparator | Shared | Facts CEI / comparator | Wrong CEI / comparator | Unfaithful CEI / comparator |",
           "|---|---:|---:|---:|---:|"]
    for t in matches:
        md.append(f"| {t['comparator']} | {t['joint_releases']} | {t['cei_facts']} / {t['comparator_facts']} | "
                  f"{t['cei_wrong']}/{t['cei_judged']} vs {t['comparator_wrong']}/{t['comparator_judged']} | "
                  f"{t['cei_unfaithful']} / {t['comparator_unfaithful']} |")
    (out / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "strategies_csaf"}, indent=2))
    print("\n".join(md))


if __name__ == "__main__":
    main()
