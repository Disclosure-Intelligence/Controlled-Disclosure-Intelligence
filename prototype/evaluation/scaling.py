#!/usr/bin/env python3
"""Scaling of the CDI selection (Chapter 5, E5).

Synthetic cases are generated with a fixed seed and varied one factor at a
time around a base setting:

  claims m   (5 evidence units per claim, so |units| = 5m + 1)
  attributes k per product family (binary, closed domains)
  configurations listed per claim c

Each case has one operator recipient whose family and version are confirmed.
Two knowledge settings are measured: the sender knows which attributes the
operator knows (one knowledge subset), or it does not (all 2^k subsets, the
default of the model). Every selection runs under a wall-clock limit; a
timeout counts as ESCALATE, which is what the process would do.

Usage (from prototype/):  python evaluation/scaling.py --out out_scaling [--timeout 60] [--seeds 5]
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import signal
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cei.decision import recipient_contexts  # noqa: E402
from cei.engine import POLICY_DIR  # noqa: E402
from cei.model import load_case, load_policy  # noqa: E402
from cei.select import select  # noqa: E402

STATUSES = ("affected", "not_affected", "fixed", "under_investigation")


def generate(m: int, k: int, c: int, seed: int, knowledge_known: bool) -> dict:
    rnd = random.Random(seed)
    attrs = [f"a{i}" for i in range(k)]
    families = [f"F{i}" for i in range(max(2, m // 3))]
    versions = ["1.0", "2.0"]
    claims, units, configurations, assessment, boxes = [], [], [], {}, []
    units.append({"id": "V_id", "type": "vulnerability_id",
                  "levels": [{"name": "id", "facts": ["vulnerability_id"], "value": {"id": "SYN-SCALE"}}]})

    def overlaps(b1, b2):
        if b1["family"] != b2["family"] or b1["version"] != b2["version"]:
            return False
        return all(b1["attrs"][a] == b2["attrs"][a] for a in set(b1["attrs"]) & set(b2["attrs"]))

    tries = 0
    while len(claims) < m and tries < 50 * m:
        tries += 1
        fam, ver = rnd.choice(families), rnd.choice(versions)
        pinned = rnd.sample(attrs, rnd.randint(1, k))
        box = {"family": fam, "version": ver, "attrs": {a: rnd.choice(("on", "off")) for a in pinned},
               "status": rnd.choice(STATUSES)}
        if any(overlaps(box, b) for b in boxes):
            continue
        boxes.append(box)
        cid = f"C{len(claims)}"
        claims.append(cid)
        half = pinned[: max(1, len(pinned) // 2)]
        units += [
            {"id": f"{cid}_id", "type": "product_identity", "claim": cid, "levels": [
                {"name": "family", "facts": ["family"], "value": {"family": fam}},
                {"name": "exact", "facts": ["family", "version"], "value": {"family": fam, "version": ver}}]},
            {"id": f"{cid}_status", "type": "status", "claim": cid,
             "levels": [{"name": "stated", "facts": ["status"], "value": box["status"]}],
             "requires": [[f"{cid}_id", "family"]]},
            {"id": f"{cid}_cond", "type": "scope_condition", "claim": cid, "levels": [
                {"name": "general", "facts": [f"condition:{a}" for a in half],
                 "value": {a: box["attrs"][a] for a in half}}] + (
                [{"name": "exact", "facts": [f"condition:{a}" for a in pinned],
                  "value": dict(box["attrs"])}] if len(pinned) > len(half) else []),
             "requires": [[f"{cid}_status", "stated"]]},
            ({"id": f"{cid}_just", "type": "justification", "claim": cid, "levels": [
                {"name": "category", "facts": ["justification"],
                 "value": {"csaf_flag": "vulnerable_code_not_present", "cdx_justification": "code_not_present"}}],
              "requires": [[f"{cid}_status", "stated"]]} if box["status"] == "not_affected" else
             {"id": f"{cid}_fix", "type": "remediation", "claim": cid, "levels": [
                 {"name": "specific", "facts": ["fix"], "value": {"category": "vendor_fix", "details": "Update."}}],
              "requires": [[f"{cid}_status", "stated"]]}),
            {"id": f"{cid}_comp", "type": "component_reference", "claim": cid, "levels": [
                {"name": "generic", "facts": ["component_kind"], "value": {"name": "Third-party library"}},
                {"name": "exact", "facts": ["component_kind", "supplier_and_version"],
                 "value": {"name": "LIB", "version": "1.2", "supplier": "Example"}, "sensitive": True}],
             "requires": [[f"{cid}_id", "exact"]]},
        ]
        for j in range(c):
            cfg_attrs = {a: box["attrs"].get(a, rnd.choice(("on", "off"))) for a in attrs}
            cfg = {"id": f"{cid}-{j}", "family": fam, "version": ver, "attrs": cfg_attrs}
            if any(x["family"] == fam and x["version"] == ver and x["attrs"] == cfg_attrs for x in configurations):
                continue
            configurations.append(cfg)
            assessment[cfg["id"]] = box["status"]
    target = boxes[0]
    knowledge = {"family": target["family"], "version": target["version"], "versionConfirmed": True,
                 "canPatchNow": True}
    if knowledge_known:
        knowledge["knownAttrs"] = attrs
    actual = next(x for x in configurations if x["family"] == target["family"] and x["version"] == target["version"])
    return {
        "id": f"scale-m{m}-k{k}-c{c}-s{seed}", "title": "scaling", "synthetic": True, "note": "",
        "manufacturer": "Example", "vulnerability": {"id": "SYN-SCALE", "title": "synthetic"},
        "configurations": configurations,
        "attributeDomains": {f: {a: {"values": ["on", "off"], "closed": True} for a in attrs} for f in families},
        "assessment": assessment, "claims": claims, "units": units,
        "recipients": [{"id": "op", "role": "operator", "kind": "operator", "senderKnowledge": knowledge,
                        "actual": {"config": actual["id"], "knownAttrs": attrs, "canPatchNow": True}}],
    }


class Timeout(Exception):
    pass


def _alarm(signum, frame):
    raise Timeout()


def run_one(m, k, c, seed, known, policy, limit):
    data = generate(m, k, c, seed, known)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(data, f)
    try:
        case = load_case(f.name)
    finally:
        Path(f.name).unlink()
    rec = case.recipients["op"]
    contexts = len(recipient_contexts(case, rec))
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(limit)
    t0 = time.perf_counter()
    try:
        sel = select(case, policy, rec, None)
        outcome, candidates, facts = sel.outcome, sel.candidates, sel.n_facts
        timeout = False
    except Timeout:
        outcome, candidates, facts, timeout = "ESCALATE", None, None, True
    finally:
        signal.alarm(0)
    ms = (time.perf_counter() - t0) * 1000
    return {"claims": m, "attributes": k, "configs_per_claim": c, "seed": seed,
            "knowledge_known": known, "units": len(case.units), "configurations": len(case.configurations),
            "contexts": contexts, "outcome": outcome, "timeout": timeout, "facts": facts,
            "candidates": candidates, "ms": round(ms, 1)}


def main(run_case=run_one):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "out_scaling")
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--seeds", type=int, default=5)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    policy = load_policy(POLICY_DIR)
    base = {"m": 5, "k": 4, "c": 3}
    grid = ([("claims", dict(base, m=m)) for m in (2, 5, 10, 20, 40)] +
            [("attributes", dict(base, k=k)) for k in (2, 4, 6, 8)] +
            [("configs_per_claim", dict(base, c=c)) for c in (1, 3, 10, 30)])
    rows = []
    for known in (True, False):
        for factor, p in grid:
            for seed in range(args.seeds):
                r = run_case(p["m"], p["k"], p["c"], seed, known, policy, args.timeout)
                r["factor"] = factor
                rows.append(r)
                print(json.dumps(r), flush=True)
    with (args.out / "scaling.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    agg = []
    keyf = lambda r: (r["knowledge_known"], r["factor"], r["claims"], r["attributes"], r["configs_per_claim"])
    for key in sorted({keyf(r) for r in rows}, key=lambda x: (not x[0], x[1], x[2], x[3], x[4])):
        rs = [r for r in rows if keyf(r) == key]
        ms = sorted(r["ms"] for r in rs)
        agg.append({"knowledge_known": key[0], "factor": key[1], "claims": key[2], "attributes": key[3],
                    "configs_per_claim": key[4], "units": rs[0]["units"],
                    "configurations_median": statistics.median(r["configurations"] for r in rs),
                    "contexts_median": statistics.median(r["contexts"] for r in rs),
                    "ms_p50": round(statistics.median(ms), 1),
                    "ms_p95": round(ms[min(len(ms) - 1, int(round(0.95 * (len(ms) - 1))))], 1),
                    "timeouts": sum(r["timeout"] for r in rs), "runs": len(rs),
                    "release": sum(r["outcome"] == "RELEASE" for r in rs)})
    with (args.out / "scaling_summary.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(agg[0]))
        w.writeheader()
        w.writerows(agg)
    (args.out / "scaling_summary.json").write_text(json.dumps({"timeout_s": args.timeout, "seeds": args.seeds,
                                                               "base": base, "rows": agg}, indent=2) + "\n")
    for a in agg:
        print(a)


if __name__ == "__main__":
    main()
