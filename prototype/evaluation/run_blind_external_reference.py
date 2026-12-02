#!/usr/bin/env python3
"""Frozen source-review comparison. Do not train/tune CDI on these labels.

Each imported vendor case is copied to a temporary file; no source input or
independent LLM verdict is modified. The reviewer scenarios are distinct from
the author-defined configuration and task model, and their agreement with
that model is NOT a measure of full-view accuracy or real human decisions.
"""
from __future__ import annotations
import argparse
import base64
import csv
import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import sys

# The CLI is invoked from prototype/ but Python sets sys.path to evaluation/.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cei.model import load_case, load_policy, bounds_for
from cei.decision import Oracle
from cei.engine import DisclosureProcess, POLICY_DIR
from cei.select import select, brute_force
from cei.view_core import view_errors

HERE = Path(__file__).resolve().parent
# The references were collected against the selector at commit archived-development-snapshot; the
# replay now runs the current code (open-world G3, minimum VEX elements) and
# records the commit it ran on.
LOCKED_CODE = "archived-development-snapshot"


def _current_commit() -> str:
    import subprocess
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                              cwd=Path(__file__).resolve().parent, check=True).stdout.strip()
    except Exception:
        return "unknown"
FILES = {"C01": "C01_krones_ksa_2022_1.json",
         "C02": "C02_reinhausen_mrsa_2022_0801.json",
         "C03": "C03_reinhausen_mrsa_2024_0401.json"}
# Confirmed properties from blinded review_contexts.csv, not judge verdicts.
CONTEXTS = {
    "RV01": {"attrs": {"plc": "SIMATIC_S7-1500"}},
    "RV02": {"versionConfirmed": False, "attrs": {"plc": "SIMATIC_S7-1500"}},
    "RV03": {"attrs": {"assembly": "SW_3-3", "mode": "PRP"}},
    "RV04": {"attrs": {"assembly": "SW_3-3", "mode": "PRP"}},
    "RV05": {"attrs": {"assembly": "SW_3-3", "mode": "PRP"}},
    "RV06": {"versionConfirmed": False, "attrs": {}, "knownAttrs": None},
    "RV07": {},
    "RV08": {},
}
# No exact counterpart for either independent two-step verification task.
ACTION = {"mitigation": "apply_mitigation", "update": "apply_fix",
          "no_specific_action": "no_action", "verify_version": None,
          "verify_assembly_and_version": None}

def run(out: Path):
    encoded = (HERE / "public_source_reference_bundle.b64").read_text().strip()
    raw = gzip.decompress(base64.b64decode(encoded, validate=True))
    dataset = json.loads(raw.decode("utf-8"))
    for filename, source in dataset["cases"].items():
        assert hashlib.sha256(source.encode("utf-8")).hexdigest() == dataset["manifest"]["cases_sha256"][filename]
    assert len(dataset["references"]) == 8
    policy = load_policy(POLICY_DIR)
    engine = DisclosureProcess()
    rows = []
    with tempfile.TemporaryDirectory(prefix="cei-blind-context-") as d:
        for ref in dataset["references"]:
            rv = ref["rv"]
            source_case = json.loads(dataset["cases"][FILES[ref["case"]]])
            record = next(r for r in source_case["recipients"] if r["id"] == ref["recipient"])
            knowledge = dict(record["senderKnowledge"])
            for key, value in CONTEXTS[rv].items():
                if value is None:
                    knowledge.pop(key, None)
                else:
                    knowledge[key] = value
            record["senderKnowledge"] = knowledge
            filename = Path(d) / (rv + ".json")
            filename.write_text(json.dumps(source_case, ensure_ascii=False), encoding="utf8")
            case = load_case(filename)
            recipient = case.recipients[ref["recipient"]]
            oracle = Oracle(case, recipient, "csaf")
            # Source status of the listed configurations the sender cannot rule out
            # (unlisted installations of the open world carry no assessment).
            assessments = sorted({case.assessment[state["config"]["id"]]
                                  for state in oracle.states
                                  if state is not None and not state["config"].get("unmodeled")})
            if not assessments:
                status = "not_evaluable"
            elif len(assessments) == 1 and assessments[0] != "not_assessed":
                status = assessments[0]
            else:
                status = "undetermined"
            actions = sorted(set(oracle.reference))
            expected_action = ACTION[ref["action_anchor"]]
            if expected_action is None:
                action_check = "NOT_COMPARABLE_ACTION_VOCABULARY"
            elif actions == [expected_action]:
                action_check = "MATCH_MODELED_ACTION"
            else:
                action_check = "MISMATCH_OR_CONTEXT_VARIATION"
            execution = engine.run(case, recipient)
            direct = select(case, policy, recipient, "csaf")
            assert (execution.outcome, execution.view) == (direct.outcome, direct.view), rv
            g1 = g2 = g3 = minimum = None
            count = None
            if execution.outcome == "RELEASE":
                b = bounds_for(case, policy, recipient)
                g1 = all(b.lo[u] <= execution.view[u] <= b.hi[u] for u in case.units)
                g2 = oracle.equivalent(execution.view)
                g3 = not view_errors(case, execution.view)
                minimum_reference = brute_force(case, policy, recipient, "csaf")
                minimum = bool(minimum_reference and minimum_reference[1] == execution.n_facts)
                count = execution.n_facts
                assert g1 and g2 and g3 and minimum, (rv,g1,g2,g3,minimum)
            rows.append({
                "rv": rv, "case": case.id, "recipient": recipient.id,
                "independent_status": ref["status"],
                "modeled_context_status": status,
                "status_match": ref["status"] == status,
                "considered_statuses": "|".join(assessments),
                "independent_action_category": ref["action_anchor"],
                "modeled_G_actions": "|".join(actions),
                "action_check": action_check,
                "context_count": len(oracle.states),
                "confirmed_version": bool(knowledge.get("versionConfirmed", False)),
                "confirmed_attrs": json.dumps(knowledge.get("attrs", {}),sort_keys=True),
                "outcome": execution.outcome, "view_facts": count,
                "g1":g1, "g2":g2, "g3":g3, "minimum":minimum,
                "source_review_is_not_ground_truth":True,
            })
    out.mkdir(parents=True, exist_ok=True)
    with (out/"cei_vs_blind_references.csv").open("w",newline="",encoding="utf8") as f:
        writer=csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    comparable=[r for r in rows if r["action_check"]!="NOT_COMPARABLE_ACTION_VOCABULARY"]
    summary={
        "references_collected_against":LOCKED_CODE,
        "replayed_with_commit":_current_commit(),
        "reference_bundle_sha256":hashlib.sha256(raw).hexdigest(),
        "contexts":len(rows),
        "source_status_agreement":str(sum(r["status_match"] for r in rows))+"/"+str(len(rows)),
        "exact_task_action_matches":str(sum(r["action_check"]=="MATCH_MODELED_ACTION" for r in comparable))+"/"+str(len(comparable)),
        "unscored_non_equivalent_action_vocabularies":len(rows)-len(comparable),
        "release":sum(r["outcome"]=="RELEASE" for r in rows),
        "escalate":sum(r["outcome"]=="ESCALATE" for r in rows),
        "no_release":sum(r["outcome"]=="NO_RELEASE" for r in rows),
        "limits":"Reference-derived model plausibility and modeled G1/G2/G3; not independently established correct view selection or real operator decisions."
    }
    (out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n",encoding="utf8")
    print(json.dumps(summary,indent=2))
    for r in rows:
        print(r["rv"],r["independent_status"],r["modeled_context_status"],
              r["modeled_G_actions"],r["action_check"],r["outcome"],r["view_facts"])

if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args()
    run(args.out)
