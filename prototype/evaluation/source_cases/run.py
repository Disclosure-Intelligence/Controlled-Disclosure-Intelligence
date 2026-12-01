"""Reproduce the paper's public-source comparisons with the released selector."""
import argparse
import base64
import csv
import gzip
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from cei.baselines import run_strategy
from cei.decision import Oracle
from cei.model import load_case, load_policy
from cei.render import render
from consumer import decide, documents, soundness
from evaluation.run_blind_external_reference import ACTION, CONTEXTS, FILES

METHODS = ("CEI", "QUALIFIED_TEMPLATE")


def selected_documents():
    """Order the inventory before consulting CVEs, statuses or remedies."""
    prior = json.loads((ROOT / "evaluation/llm_judges/j2_corpus_statements.json").read_text())
    exclude = {row["advisory"] for row in prior}
    with (ROOT / "corpus/advisories_cisa_ot.csv").open(encoding="utf8", newline="") as stream:
        inventory = {row["id"]: row["file"] for row in csv.DictReader(stream)
                     if row["year"] == "2025" and row["id"] not in exclude}

    def key(advisory):
        return hashlib.sha256(("cei-source-holdout-v1|" + advisory.upper()).encode()).digest()

    return [(k, inventory[k]) for k in sorted(inventory, key=key)[:6]]


def verify_csaf(records, checkout):
    """Optional verification from the pinned public archive, without network access."""
    def products(branches, path):
        for branch in branches:
            full_path = path + [[branch["category"], branch["name"]]]
            if "product" in branch:
                yield branch["product"]["product_id"], full_path
            yield from products(branch.get("branches", []), full_path)

    for row in records:
        data = (checkout / "csaf_files/OT/white" / row["file"]).read_bytes()
        blob = b"blob " + str(len(data)).encode() + b"\0" + data
        assert hashlib.sha1(blob).hexdigest() == row["git_blob"], row["file"]
        doc = json.loads(data)
        vuln = min((v for v in doc["vulnerabilities"] if v.get("cve")), key=lambda v: v["cve"])
        pid = min(vuln["product_status"]["known_affected"])
        assert (vuln["cve"], pid) == (row["cve"], row["product_id"])
        assert dict(products(doc["product_tree"]["branches"], []))[pid] == row["branches"]
        source_remedies = [r for r in vuln.get("remediations", []) if pid in r.get("product_ids", [])]
        for action in row["actions"]:
            for index in action["remediation_indices"]:
                assert index < len(source_remedies)


def identifier(case):
    """The legacy replay stored the CVE in metadata, predating the mandatory fact."""
    return {"id": "V_id", "type": "vulnerability_id",
            "levels": [{"name": "id", "facts": ["vulnerability_id"],
                        "value": {"id": case["vulnerability"]["id"]}}]}


def sourced_case(row):
    branches = dict(row["branches"])
    family = branches["product_name"]
    raw_range = branches["product_version_range"]
    match = re.fullmatch(r"(<=|<)v?(\d+(?:\.\d+)*)", raw_range)
    if not match:
        raise ValueError("Unsupported version range in frozen selection: " + raw_range)
    scope = {"family": family, "range": "vers:generic/" + "".join(match.groups())}
    # The sampled unit is a single product/CVE claim, not the full advisory.
    raw = {"id": row["id"], "title": family, "manufacturer": branches["vendor"],
           "vulnerability": {"id": row["cve"], "title": row["cve"]},
           "claims": ["target"], "assessment": {"installed": "affected"},
           "configurations": [{"id": "installed", "family": family, "version": row["installed"],
                               "attrs": {}}], "recipients": []}
    units = [
        identifier(raw),
        {"id": "product", "type": "product_identity", "claim": "target",
         "levels": [{"name": "family", "facts": ["family"], "value": {"family": family}},
                    {"name": "range", "facts": ["family", "version_range"], "value": scope}]},
        {"id": "status", "type": "status", "claim": "target", "requires": [["product", "family"]],
         "levels": [{"name": "stated", "facts": ["status"], "value": "affected"}]},
    ]
    for action in row["actions"]:
        kind = action["kind"]
        units.append({"id": kind, "type": "remediation", "claim": "target",
                      "requires": [["status", "stated"]],
                      "levels": [{"name": "specific", "facts": [kind],
                                  "value": {"category": "vendor_fix" if kind == "fix" else "mitigation",
                                            "details": action["text"]}}]})
    raw["units"] = units
    for window in ("open", "closed"):
        knowledge = {"family": family, "version": row["installed"], "versionConfirmed": True,
                     "attrs": {}, "knownAttrs": [], "canPatchNow": window == "open"}
        raw["recipients"].append({"id": window, "role": "operator", "kind": "operator",
                                  "senderKnowledge": knowledge,
                                  "actual": {"config": "installed", "knownAttrs": [],
                                             "canPatchNow": window == "open"}})
    return raw


def vendor_cases():
    archive = (ROOT / "evaluation/public_source_reference_bundle.b64").read_text().strip()
    bundle = json.loads(gzip.decompress(base64.b64decode(archive, validate=True)))
    for ref in bundle["references"]:
        rv = ref["rv"]
        if ref["case"] not in ("C02", "C03"):
            continue
        contents = bundle["cases"][FILES[ref["case"]]]
        assert hashlib.sha256(contents.encode()).hexdigest() == bundle["manifest"]["cases_sha256"][FILES[ref["case"]]]
        raw = json.loads(contents)
        raw["units"].append(identifier(raw))
        recipient = next(r for r in raw["recipients"] if r["id"] == ref["recipient"])
        sk = recipient["senderKnowledge"]
        for k, v in CONTEXTS[rv].items():
            if v is None:
                sk.pop(k, None)
            else:
                sk[k] = v
        if rv in ("RV03", "RV04", "RV05", "RV07", "RV08"):
            cfg = next(c for c in raw["configurations"] if c["family"] == sk["family"]
                       and c["version"] == sk["version"]
                       and all(c.get("attrs", {}).get(k) == v for k, v in sk.get("attrs", {}).items()))
            recipient["actual"] = {"config": cfg["id"], "knownAttrs": sk.get("knownAttrs", []),
                                   "canPatchNow": sk["canPatchNow"]}
        anchor = ACTION[ref["action_anchor"]]
        if ref["case"] == "C02":
            yield "known_vignette", rv, raw, recipient, anchor
        else:
            yield "source_incomplete", rv, raw, recipient, anchor
            # Apply the same source-supported reason to both assessed products.
            for claim in raw["claims"]:
                status = next(u for u in raw["units"] if u.get("claim") == claim and u["type"] == "status")
                raw["units"].append({"id": claim + "_reason", "claim": claim, "type": "justification",
                                     "requires": [[status["id"], status["levels"][0]["name"]]],
                                     "levels": [{"name": "category", "facts": ["justification"],
                                                 "value": {"csaf_flag": "vulnerable_code_not_present",
                                                           "cdx_justification": "code_not_present"}}]})
            yield "source_completed", rv, raw, recipient, anchor


def experiment(policy, path, group, item, raw, rec, expected):
    path.write_text(json.dumps(raw), encoding="utf8")
    case = load_case(path)
    recipient = case.recipients[rec["id"]]
    reference = "|".join(sorted(set(Oracle(case, recipient, "csaf").reference)))
    for name in METHODS:
        result = run_strategy(name, case, policy, recipient, "csaf")
        row = {"group": group, "source": raw["id"], "item": item, "strategy": name,
               "source_action": expected or "", "full_model_actions": reference,
               "outcome": result.outcome, "reason": result.reason,
               "facts": None, "received_action": "", "matches_source": None,
               "unsupported_claims": None, "released_fields": ""}
        if result.outcome == "RELEASE":
            doc = render(case, result.view, "csaf", rec["id"], policy.marking(rec["role"]))
            reading = documents.read(doc, "csaf")
            row["unsupported_claims"] = len(soundness.fidelity(reading, raw)["unfaithful"])
            row["facts"] = case.n_facts(result.view)
            row["released_fields"] = " ".join(sorted(u + ":" + case.units[u].level(i).name
                                                     for u, i in result.view.items() if i))
            if rec.get("actual"):
                row["received_action"] = decide.decide(reading, rec, raw["configurations"])
                if expected:
                    row["matches_source"] = row["received_action"] == expected
        yield row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=HERE / "results.csv")
    parser.add_argument("--verify-csaf", type=Path, metavar="CHECKOUT")
    args = parser.parse_args()
    records = json.loads((HERE / "cisa_sample.json").read_text(encoding="utf8"))
    assert selected_documents() == [(r["id"], r["file"]) for r in records]
    if args.verify_csaf:
        verify_csaf(records, args.verify_csaf)
    policy = load_policy(ROOT / "policy")
    results = []
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=args.out.parent, suffix=".json", delete=False) as tmp:
        path = Path(tmp.name)
    try:
        for group, item, raw, rec, expected in vendor_cases():
            results.extend(experiment(policy, path, group, item, raw, rec, expected))
        for record in records:
            raw = sourced_case(record)
            for rec in raw["recipients"]:
                results.extend(experiment(policy, path, "new_cisa_projection", rec["id"], raw,
                                          rec, record["anchors"][rec["id"]]))
    finally:
        path.unlink(missing_ok=True)
    with args.out.open("w", encoding="utf8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(results[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(results)
    print(f"{len(results)} strategy/request results written to {args.out}")


if __name__ == "__main__":
    main()
