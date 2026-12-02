#!/usr/bin/env python3
"""J4 robustness: do the CDI outcomes depend on the declared references?

For every J4 item on which the reader panel disagrees with the declared
reference, the reference is changed as the panel says: a declared
"x requires y" is removed if the panel majority says x is not misleading
without y, and "x requires y" is added (at y's lowest level) if the panel
majority says it is. All panel changes are applied together, every request
of the three synthetic cases is run again through the BPMN process, and the
outcome and released view are compared with the declared-reference run.

This is the robustness analysis reported in Chapter 5 (E6, J4). It does not
change the declared references in the cases (pre-registration, item 4).

Usage (from prototype/): python evaluation/llm_judges/reference_robustness.py
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))
from cei.engine import DisclosureProcess  # noqa: E402
from cei.model import load_case  # noqa: E402

CASES = {"case01": "case01_machine_variants.json", "case02": "case02_gateway_panel.json",
         "case03": "case03_software_supply_chain.json"}


def run(case_path: Path) -> dict:
    case = load_case(case_path)
    out = {}
    for rid, r in case.recipients.items():
        res = DisclosureProcess().run(case, r, "csaf")
        out[rid] = (res.outcome, json.dumps(res.view, sort_keys=True) if res.view else None)
    return out


def main() -> None:
    results = json.loads((HERE / "results" / "judge_results.json").read_text(encoding="utf-8"))
    changes = results["J4"]["panel_disagrees_with_declared"]
    docs = {c: json.loads((ROOT / "cases" / f).read_text(encoding="utf-8")) for c, f in CASES.items()}
    applied = []
    for ch in changes:
        units = {u["id"]: u for u in docs[ch["case"]]["units"]}
        x, y = units[ch["x"]], units[ch["y"]]
        req = x.setdefault("requires", [])
        if ch["reference"] == "requires":        # panel: x is fine without y
            before = len(req)
            req[:] = [r for r in req if r[0] != ch["y"]]
            applied.append({**ch, "change": "removed", "effective": len(req) < before})
        else:                                    # panel: x needs y
            if not any(r[0] == ch["y"] for r in req):
                req.append([ch["y"], y["levels"][0]["name"]])
            applied.append({**ch, "change": "added", "effective": True})
    report = {"changes": len(applied), "by_case": {}, "differences": []}
    with tempfile.TemporaryDirectory() as tmp:
        for c, f in CASES.items():
            base = run(ROOT / "cases" / f)
            alt_path = Path(tmp) / f
            alt_path.write_text(json.dumps(docs[c]), encoding="utf-8")
            alt = run(alt_path)
            same = sum(1 for rid in base if base[rid] == alt.get(rid))
            report["by_case"][c] = {"requests": len(base), "unchanged": same}
            for rid in base:
                if base[rid] != alt.get(rid):
                    report["differences"].append({"case": c, "recipient": rid, "declared": base[rid], "panel": alt.get(rid)})
    report["requests"] = sum(v["requests"] for v in report["by_case"].values())
    report["unchanged"] = sum(v["unchanged"] for v in report["by_case"].values())
    report["applied"] = applied
    (HERE / "results" / "reference_robustness.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("changes", "requests", "unchanged", "by_case")}, indent=1))
    for d in report["differences"]:
        print(d)


if __name__ == "__main__":
    main()
