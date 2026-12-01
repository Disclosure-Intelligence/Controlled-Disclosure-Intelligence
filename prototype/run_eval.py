"""Run every disclosure strategy on every case, recipient and format.

Sender side (package ``cei``) produces views and renders them. CEI itself
runs as the executable BPMN process (process/disclosure_process.bpmn with the
DMN decisions in policy/, executed by SpiffWorkflow via cei.engine); the
baselines and ablations are computed directly. Evaluation side (package
``consumer``) sees only the rendered documents, the case's configuration
facts, and the expected decisions from ``annotations/``.

Usage:  python run_eval.py [--out out]
Writes: out/docs/<case>/<format>/<strategy>/<recipient>.json,
        out/results.csv (incl. the BPMN trace of every CEI run), out/summary.md
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

from cei import audit
from cei.baselines import STRATEGIES, run_strategy
from cei.engine import POLICY_DIR, DisclosureProcess
from cei.model import bounds_for, load_case, load_policy
from cei.render import FORMATS, render
from cei.select import Selection
from consumer import decide, documents, schema, soundness

ROOT = Path(__file__).resolve().parent
PROCESS = DisclosureProcess()
FIELDS = ["case", "recipient", "role", "format", "strategy", "outcome", "reason", "expected", "decision",
          "decision_ok", "unfaithful", "understated", "overstated", "relabelled", "unassessed",
          "unsafe", "imprecise", "format_problems", "schema_errors",
          "auth_violations", "obligation_violations", "leaks", "facts", "released_units", "sensitive_units", "trace"]


def run(strategy, case, policy, recipient, fmt) -> tuple:
    """CEI runs through the BPMN process engine; everything else directly."""
    if strategy == "CEI":
        r = PROCESS.run(case, recipient, fmt)
        return Selection(r.outcome, r.view, r.reason, r.n_facts, r.candidates), " > ".join(r.trace)
    return run_strategy(strategy, case, policy, recipient, fmt), ""


def evaluate(out_dir: Path) -> list:
    policy = load_policy(POLICY_DIR)
    rows = []
    for case_path in sorted((ROOT / "cases").glob("*.json")):
        case = load_case(case_path)
        raw = json.loads(case_path.read_text(encoding="utf-8"))
        expected = json.loads((ROOT / "annotations" / f"{case.id}.json").read_text(encoding="utf-8"))["expected"]
        for rec in raw["recipients"]:
            recipient = case.recipients[rec["id"]]
            b = bounds_for(case, policy, recipient)
            for fmt in FORMATS:
                for strategy in STRATEGIES:
                    sel, trace = run(strategy, case, policy, recipient, fmt)
                    row = {"case": case.id, "recipient": rec["id"], "role": rec["role"], "format": fmt,
                           "strategy": strategy, "outcome": sel.outcome, "reason": sel.reason,
                           "expected": expected[rec["id"]], "decision": "", "decision_ok": "",
                           "unfaithful": 0, "understated": 0, "overstated": 0, "relabelled": 0,
                           "unassessed": 0,
                           "unsafe": 0, "imprecise": 0, "format_problems": 0, "schema_errors": 0,
                           "auth_violations": 0, "obligation_violations": 0, "leaks": 0, "facts": 0,
                           "released_units": "", "sensitive_units": "", "trace": trace}
                    if sel.outcome == "RELEASE":
                        view = sel.view
                        doc = render(case, view, fmt, rec["id"], policy.marking(rec["role"]))
                        path = out_dir / "docs" / case.id / fmt / strategy / f"{rec['id']}.json"
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
                        reading = documents.read(doc, fmt)
                        verdict = soundness.check(reading, raw["configurations"], raw["assessment"])
                        faithful = soundness.fidelity(reading, raw)
                        decision = decide.decide(reading, rec, raw["configurations"])
                        row.update({
                            "decision": decision,
                            "decision_ok": decision == expected[rec["id"]],
                            "unfaithful": len(faithful["unfaithful"]),
                            "understated": len(faithful["understated"]),
                            "overstated": len(faithful["overstated"]),
                            "relabelled": len(faithful["relabelled"]),
                            "unassessed": len(faithful["unassessed"]),
                            "unsafe": len(verdict["unsafe"]), "imprecise": len(verdict["imprecise"]),
                            "format_problems": len(reading.problems),
                            "schema_errors": len(schema.errors(doc, fmt)),
                            "auth_violations": sum(1 for u, k in view.items() if k > b.hi[u]),
                            "obligation_violations": sum(1 for u, k in view.items() if k < b.lo[u]),
                            "leaks": len(audit.leaks(case, view, fmt, rec["id"], policy.marking(rec["role"]))),
                            "facts": case.n_facts(view),
                            "released_units": " ".join(sorted(f"{u}:{case.units[u].levels[k-1].name}"
                                                              for u, k in view.items() if k)),
                            "sensitive_units": " ".join(case.sensitive_units(view)),
                        })
                    rows.append(row)
    return rows


def summarize(rows: list) -> str:
    groups = defaultdict(list)
    for r in rows:
        groups[(r["strategy"], r["format"])].append(r)
    head = ("| Strategy | Format | Released | Escalated | Correct decisions | Wrong decisions | "
            "Unfaithful statements | Understated | Overstated | Unassessed coverage | "
            "Format problems | Schema-invalid docs | Permission violations | "
            "Payload leaks | Sensitive units | Mean facts |")
    lines = [head, "|" + "---|" * 16]
    for strategy in STRATEGIES:
        for fmt in FORMATS:
            g = groups[(strategy, fmt)]
            rel = [r for r in g if r["outcome"] == "RELEASE"]
            judged = [r for r in rel if r["expected"] != "n/a"]
            correct = sum(1 for r in judged if r["decision_ok"] is True)
            wrong = sum(1 for r in judged if r["decision_ok"] is False)
            mean = sum(r["facts"] for r in rel) / len(rel) if rel else 0
            sens = sum(len(r["sensitive_units"].split()) for r in rel)
            lines.append(
                f"| {strategy} | {fmt} | {len(rel)} | {sum(r['outcome'] == 'ESCALATE' for r in g)} | "
                f"{correct}/{len(judged)} | {wrong} | {sum(r['unfaithful'] for r in rel)} | "
                f"{sum(r['understated'] for r in rel)} | {sum(r['overstated'] for r in rel)} | "
                f"{sum(r['unassessed'] for r in rel)} | "
                f"{sum(r['format_problems'] for r in rel)} | {sum(1 for r in rel if r['schema_errors'])} | "
                f"{sum(r['auth_violations'] for r in rel)} | {sum(r['leaks'] for r in rel)} | "
                f"{sens} | {mean:.1f} |")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "out"))
    out_dir = Path(parser.parse_args().out)
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = evaluate(out_dir)
    with (out_dir / "results.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    summary = summarize(rows)
    note = ("Synthetic cases and provisional expected decisions; illustrative only, "
            "not evidence of practical superiority. CSAF/CycloneDX rendering happens "
            "AFTER the format-independent CEI selection. Unfaithful statements are "
            "counted by the independent consumer-side open-world check "
            "(consumer/soundness.fidelity).\n\n")
    (out_dir / "summary.md").write_text("# CEI evaluation summary\n\n" + note + summary + "\n", encoding="utf-8")
    print(summary)


if __name__ == "__main__":
    main()
