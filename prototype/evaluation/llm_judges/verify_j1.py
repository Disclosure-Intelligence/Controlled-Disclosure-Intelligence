"""Verify whether the current CDI selections still produce the archived J1 notices.

The reader answers and packets stay frozen. This comparison does not resample
contexts or call a reader model. Run: python evaluation/llm_judges/verify_j1.py
"""
import json
import re

from make_packets import (HERE, ROOT, POLICY_DIR, context_text, load_case,
                          load_policy, notice_text, recipient_contexts, run_strategy)


def main():
    keys = json.loads((HERE / "keys.json").read_text(encoding="utf-8"))["items"]
    target_ids = {item for item, details in keys.items()
                  if details["study"] == "J1" and details.get("strategy") == "CEI"}
    cases = {}
    for path in sorted((ROOT / "cases").glob("*.json")):
        case = load_case(path)
        cases[case.id] = case
    policy = load_policy(POLICY_DIR)
    rendered = {}
    seen, notices, contexts = set(), set(), set()
    item_pattern = re.compile(r"^## Item (J1-\d+)\n\nNotice:\n```\n(.*?)\n```\n\n"
                              r"Your installation: ([^\n]+)", re.M | re.S)
    for path in sorted((HERE / "packets").glob("J1_A*.md")):
        for item, original, context in item_pattern.findall(path.read_text(encoding="utf-8")):
            if item not in target_ids:
                continue
            if item in seen:
                raise ValueError(f"Duplicate archived item {item}")
            seen.add(item)
            metadata = keys[item]
            request = metadata["case"], metadata["recipient"]
            if request not in rendered:
                case = cases[request[0]]
                recipient = case.recipients[request[1]]
                selected = run_strategy("CEI", case, policy, recipient, "csaf")
                notice = notice_text(case, selected.view) if selected.outcome == "RELEASE" else None
                descriptions = {context_text(case, state) for state in recipient_contexts(case, recipient)}
                rendered[request] = notice, descriptions
            notice, descriptions = rendered[request]
            if notice == original:
                notices.add(item)
            if context in descriptions:
                contexts.add(item)
    report = {"archived_items": len(target_ids), "unchanged_notices": len(notices),
              "represented_contexts": len(contexts), "missing_items": sorted(target_ids - seen),
              "changed_notice_items": sorted(seen - notices), "changed_context_items": sorted(seen - contexts)}
    print(json.dumps(report, indent=2))
    return int(not target_ids or notices != target_ids or contexts != target_ids)


if __name__ == "__main__":
    raise SystemExit(main())
