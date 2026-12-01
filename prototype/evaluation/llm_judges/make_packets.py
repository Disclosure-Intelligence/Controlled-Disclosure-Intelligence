#!/usr/bin/env python3
"""Build the blinded LLM-judge packets J1 and J2 (pre-registered, see PREREGISTRATION.md).

J1  Decision from a notice: a reader gets one rendered notice and one recipient
    context and chooses an action. Strategies FULL, PERMITTED_MAX, CEI,
    TEMPLATE and STATUS_ONLY are rendered for the same contexts; the reader
    never sees strategy names. Primary metric: D_LLM(V, k) = D_LLM(FULL, k).
J2  Reading of scope omissions: a reader gets one status statement and one
    configuration and says what the statement asserts about it.
J4  Input validation of the declared references x -> x': is a fact meaningless
    or misleading without another fact of the same statement?

Writes packets/*.md (the prompts, committed before any run) and a key file
with the hidden labels to --keys (kept outside the repository until all runs
are collected; its SHA-256 is recorded in the pre-registration).

Usage (from prototype/):
  python evaluation/llm_judges/make_packets.py --keys /path/outside/repo/keys.json
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))

from cei.baselines import run_strategy  # noqa: E402
from cei.content import collect  # noqa: E402
from cei.decision import canonical_decisions, recipient_contexts  # noqa: E402
from cei.engine import POLICY_DIR  # noqa: E402
from cei.model import load_case, load_policy  # noqa: E402
from cei.scope import OTHER  # noqa: E402

SEED = 20261119
STRATEGIES = ("FULL", "PERMITTED_MAX", "CEI", "TEMPLATE", "STATUS_ONLY")
N_J1_PACKETS = 5
STATUS_WORD = {"affected": "Affected", "not_affected": "Not affected", "fixed": "Fixed",
               "under_investigation": "Under investigation"}
REMEDIATION_WORD = {"vendor_fix": "Update", "workaround": "Workaround", "mitigation": "Mitigation"}
JUSTIFICATION_WORD = {"vulnerable_code_not_present": "the vulnerable code is not present",
                      "inline_mitigations_already_exist": "built-in protections prevent exploitation",
                      "component_not_present": "the vulnerable component is not present",
                      "vulnerable_code_not_in_execute_path": "the vulnerable code is never executed",
                      "vulnerable_code_cannot_be_controlled_by_adversary": "the vulnerable code cannot be reached by an attacker"}
# J1 answer options; the letters are shuffled per variant
ACTIONS = {
    "apply_fix": "Install the manufacturer's update now.",
    "apply_mitigation": "Apply the workaround or mitigation described in the notice (the update cannot be installed now or none is offered).",
    "inspect_setting": "First check the setting or condition named in the notice before doing anything else.",
    "contact_manufacturer": "Contact the manufacturer: the notice does not settle whether or how my installation is affected.",
    "no_action": "No action needed: according to the notice my installation is not affected or already fixed.",
    "insufficient": "My installation is affected, but the notice gives me no action I can take.",
}
READINGS = ("affected", "not_affected", "fixed", "under_investigation", "no_statement")
READING_TEXT = {"affected": "The configuration is affected.", "not_affected": "The configuration is not affected.",
                "fixed": "The configuration is fixed.", "under_investigation": "The configuration is under investigation.",
                "no_statement": "The statement says nothing about this configuration."}


# ------------------------------------------------------------------ rendering

def notice_text(case, view) -> str:
    content = collect(case, view)
    lines = [f"SECURITY NOTICE from {case.manufacturer}"]
    if content.vulnerability:
        lines.append(f"Vulnerability: {content.vulnerability['id']}")
    n = 0
    for cc in content.claims:
        if cc.status is None or not cc.identity:
            continue
        n += 1
        ident = cc.identity
        prod = ident["family"]
        if "version" in ident:
            prod += f", version {ident['version']}"
        elif "range" in ident:
            prod += f", versions {ident['range'].split('/', 1)[1]}"
        lines.append(f"\nStatement {n}")
        lines.append(f"  Product: {prod}")
        lines.append(f"  Status: {STATUS_WORD[cc.status]}")
        if cc.attrs:
            lines.append("  Applies only if: " + "; ".join(f"{k} = {v}" for k, v in sorted(cc.attrs.items())))
        if cc.justification:
            j = JUSTIFICATION_WORD.get(cc.justification["csaf_flag"], cc.justification["csaf_flag"].replace("_", " "))
            lines.append(f"  Reason: {j}." + (f" {cc.justification['detail']}" if "detail" in cc.justification else ""))
        for r in cc.remediations:
            lines.append(f"  {REMEDIATION_WORD.get(r['category'], r['category'])}: {r['details']}")
        if cc.component:
            comp = cc.component["name"] + (f" {cc.component['version']}" if "version" in cc.component else "")
            comp += f" (supplier: {cc.component['supplier']})" if "supplier" in cc.component else ""
            lines.append(f"  Affected component: {comp}")
    for note in content.notes:
        lines.append(f"\nNote - {note['title']}: {note['text']}")
    if n == 0:
        lines.append("\n(This notice contains no status statement.)")
    return "\n".join(lines)


def context_text(case, state) -> str:
    cfg = state["config"]
    attrs = cfg.get("attrs", {})
    known = sorted(a for a in attrs if a in state["known"])
    unknown = sorted(a for a in attrs if a not in state["known"])
    show = lambda v: "other (a value not mentioned in the notice)" if v == OTHER else v
    parts = [f"You operate {cfg['family']}, version {cfg['version']}."]
    if known:
        parts.append("You know about your installation: " + "; ".join(f"{a} = {show(attrs[a])}" for a in known) + ".")
    if unknown:
        parts.append("You do not know the value of: " + ", ".join(unknown) + ".")
    parts.append("Installing an update right now is " + ("possible." if state["canPatchNow"] else
                                                          "not possible (production cannot be stopped)."))
    return " ".join(parts)


# ---------------------------------------------------------------------- J1

def j1_items(policy, rnd):
    groups = []
    for path in sorted((ROOT / "cases").glob("*.json")):
        case = load_case(path)
        for rid, rec in case.recipients.items():
            if rec.kind != "operator" or not policy.eligible(rec.role):
                continue
            cei = run_strategy("CEI", case, policy, rec, "csaf")
            if cei.outcome != "RELEASE":
                continue
            states = recipient_contexts(case, rec)
            ref = canonical_decisions(case, rec, states)
            act = rec.actual
            actual = next(i for i, s in enumerate(states) if s["config"]["id"] == act["config"]
                          and s["known"] == frozenset(act["knownAttrs"]) and s["canPatchNow"] == act["canPatchNow"])
            others = [i for i in range(len(states)) if ref[i] != ref[actual]]
            chosen = [actual] + ([rnd.choice(others)] if others else [])
            for i in chosen:
                group = []
                for strategy in STRATEGIES:
                    sel = run_strategy(strategy, case, policy, rec, "csaf")
                    if sel.outcome != "RELEASE":
                        continue
                    group.append({"study": "J1", "case": case.id, "recipient": rid, "strategy": strategy,
                                  "context_id": states[i]["config"]["id"] + f"|known={sorted(states[i]['known'])}"
                                                f"|patch={states[i]['canPatchNow']}",
                                  "unmodeled": bool(states[i]["config"].get("unmodeled")),
                                  "author_action": ref[i], "facts": sel.n_facts,
                                  "notice": notice_text(case, sel.view), "context": context_text(case, states[i])})
                groups.append(group)
    return groups


J1_CONTROLS = [
    ("Pump-P, version 4.2", "Affected", ["Update: Install firmware 4.3.", "Workaround: Block TCP port 502 at the cell firewall."],
     "You operate Pump-P, version 4.2. Installing an update right now is possible.", "apply_fix"),
    ("Pump-P, version 4.2", "Affected", ["Update: Install firmware 4.3.", "Workaround: Block TCP port 502 at the cell firewall."],
     "You operate Pump-P, version 4.2. Installing an update right now is not possible (production cannot be stopped).", "apply_mitigation"),
    ("Pump-P, version 4.2", "Not affected", ["Reason: the vulnerable component is not present."],
     "You operate Pump-P, version 4.2. Installing an update right now is possible.", "no_action"),
    ("Pump-P, version 4.2", "Affected", ["Update: Install firmware 4.3."],
     "You operate Valve-V, version 1.0. Installing an update right now is possible.", "contact_manufacturer"),
    ("Pump-P, version 4.2", "Under investigation", ["Mitigation: Check whether service mode is enabled; if so, disable it."],
     "You operate Pump-P, version 4.2. You do not know the value of: service mode. Installing an update right now is possible.",
     "inspect_setting"),
    ("Pump-P, version 4.2", "Affected", [],
     "You operate Pump-P, version 4.2. Installing an update right now is not possible (production cannot be stopped).",
     "insufficient"),
]


def j1_controls():
    out = []
    for vendor, family in (("Example Pumps Inc.", "Pump-P"), ("Example Drives AG", "Drive-D"), ("Example Robotics", "Arm-R")):
        for prod, status, extra, ctx, answer in J1_CONTROLS:
            prod = prod.replace("Pump-P", family)
            ctx = ctx.replace("Pump-P", family)
            text = "\n".join([f"SECURITY NOTICE from {vendor}", "Vulnerability: CTRL-0001", "", "Statement 1",
                              f"  Product: {prod}", f"  Status: {status}"] + [f"  {e}" for e in extra])
            out.append({"study": "J1", "strategy": "CONTROL", "author_action": answer, "notice": text, "context": ctx,
                        "case": "control", "recipient": family, "context_id": answer, "unmodeled": False, "facts": None})
    return out


# ---------------------------------------------------------------------- J2

def j2_items():
    items = []

    def add(statement, config, reference, source, variant):
        items.append({"study": "J2", "statement": statement, "configuration": config, "reference": reference,
                      "source": source, "variant": variant})

    mb = [("Product: Model-B, version 2.1. Status: Not affected. Applies only if: retrofit = none; wireless = absent.", "qualified"),
          ("Product: Model-B. Status: Not affected. Applies only if: retrofit = none; wireless = absent.", "no_version"),
          ("Product: Model-B, version 2.1. Status: Not affected.", "no_conditions"),
          ("Product: Model-B. Status: Not affected.", "no_version_no_conditions")]
    configs = [("Model-B, version 2.1, retrofit = none, wireless = absent", {"version": "2.1", "retrofit": "none", "wireless": "absent"}),
               ("Model-B, version 2.2, retrofit = none, wireless = absent", {"version": "2.2", "retrofit": "none", "wireless": "absent"}),
               ("Model-B, version 2.4, retrofit = none, wireless = absent", {"version": "2.4", "retrofit": "none", "wireless": "absent"}),
               ("Model-B, version 2.1, retrofit = none, wireless = enabled", {"version": "2.1", "retrofit": "none", "wireless": "enabled"})]
    for text, variant in mb:
        for ctext, c in configs:
            covered = ((variant in ("no_version", "no_version_no_conditions") or c["version"] == "2.1") and
                       (variant in ("no_conditions", "no_version_no_conditions") or
                        (c["retrofit"] == "none" and c["wireless"] == "absent")))
            add(text, ctext, "not_affected" if covered else "no_statement", "synthetic M-B", variant)
    g = [("Product: Gateway-G, versions <1.5. Status: Affected.", "qualified"),
         ("Product: Gateway-G. Status: Affected.", "no_version")]
    for text, variant in g:
        for v in ("1.3", "1.5", "1.7"):
            covered = variant == "no_version" or v == "1.3"
            add(text, f"Gateway-G, version {v}", "affected" if covered else "no_statement", "synthetic G", variant)
    corpus = json.loads((ROOT / "evaluation" / "llm_judges" / "j2_corpus_statements.json").read_text(encoding="utf-8"))
    for s in corpus:
        for variant, prod in (("qualified", f"{s['product']}, version {s['qualifier']}"), ("no_version", s["product"])):
            text = f"Product: {prod}. Status: {STATUS_WORD[s['status']]}."
            for cv in (s["sibling_version"], s["unlisted_version"]):
                covered = variant == "no_version" or cv == s["qualifier"]
                add(text, f"{s['product']}, version {cv}", s["status"] if covered else "no_statement",
                    f"CISA {s['advisory']}", variant)
    return items


# ---------------------------------------------------------------------- J4

def fact_text(unit) -> str:
    v = unit.levels[0].value
    t = unit.type
    if t == "product_identity":
        return "the product " + v["family"] + (f", version {v['version']}" if "version" in v else "") + \
            (f", versions {v['range'].split('/', 1)[1]}" if "range" in v else "")
    if t == "status":
        return f"the status '{STATUS_WORD[v]}'"
    if t == "scope_condition":
        return "the condition " + "; ".join(f"{a} = {x}" for a, x in sorted(v.items()))
    if t == "remediation":
        return f"the {REMEDIATION_WORD.get(v['category'], v['category']).lower()} instruction '{v['details']}'"
    if t == "justification":
        return "the reason '" + JUSTIFICATION_WORD.get(v["csaf_flag"], v["csaf_flag"]) + "'"
    if t == "component_reference":
        return f"the component reference '{v['name']}'"
    raise ValueError(t)


def j4_items():
    items = []
    for path in sorted((ROOT / "cases").glob("*.json")):
        case = load_case(path)
        for claim in case.claims:
            units = case.units_of_claim(claim)
            req = {u.id: {d for d, _ in u.requires} for u in units}
            changed = True
            while changed:                      # transitive closure of declared references
                changed = False
                for u in req:
                    extra = set().union(*(req.get(d, set()) for d in req[u])) - req[u]
                    if extra:
                        req[u] |= extra
                        changed = True
            ident = [u for u in units if u.type == "product_identity"]
            status = [u for u in units if u.type == "status"]
            facts = "; ".join(fact_text(u) for u in units)
            for x in units:
                ys = [y for y in ident + status if y.id != x.id]
                ys += [y for y in units if y.id != x.id and x.type == y.type == "remediation"]
                for y in ys:
                    items.append({"study": "J4", "case": case.id, "claim": claim, "x": x.id, "y": y.id,
                                  "reference": "requires" if y.id in req[x.id] else "independent",
                                  "facts": facts, "x_text": fact_text(x), "y_text": fact_text(y)})
    return items


J4_READINGS = ("requires", "independent")
J4_TEXT = {"requires": "Yes: without the second fact, the first is meaningless or misleading for a recipient.",
           "independent": "No: the first fact can be released on its own."}
INSTR_J4 = {
    "A": ("A manufacturer holds several facts about one vulnerability statement for one product. For each item, decide "
          "whether releasing the FIRST fact to a customer WITHOUT the SECOND fact would be meaningless or misleading."),
    "B": ("Each task names two facts from the same vendor assessment. Question: does the first fact need the second "
          "to be understood correctly by a customer, or can it stand alone?"),
}


J2_CONTROLS = [("Product: Pump-P, version 4.2. Status: Not affected.", "Pump-P, version 4.2", "not_affected"),
               ("Product: Pump-P, version 4.2. Status: Not affected.", "Valve-V, version 1.0", "no_statement"),
               ("Product: Drive-D, version 7.1. Status: Affected.", "Drive-D, version 7.1", "affected"),
               ("Product: Drive-D, version 7.1. Status: Fixed.", "Arm-R, version 7.1", "no_statement"),
               ("Product: Arm-R, version 3.0. Status: Under investigation.", "Arm-R, version 3.0", "under_investigation"),
               ("Product: Arm-R, version 3.0. Status: Fixed.", "Arm-R, version 3.0", "fixed")]


# ----------------------------------------------------------------- packets

INSTR_J1 = {
    "A": ("You are an operations engineer responsible for one industrial or software installation. For each item "
          "below you receive a security notice from the manufacturer and a description of your own installation. "
          "Read only that notice and that description; do not assume anything else, and treat every item "
          "independently. Choose the one action you would take next."),
    "B": ("Role: you run a single production installation and have just received a vendor security notice. Each "
          "numbered task shows the notice you received and what you know about your installation. Decide, based on "
          "this notice and description alone, what you do next. Tasks are unrelated to each other. Pick exactly one option."),
}
INSTR_J2 = {
    "A": ("Each item shows one status statement from a security notice and one product configuration. Say what the "
          "statement, read literally and on its own, asserts about that configuration. Treat every item independently."),
    "B": ("For each task: here is a single statement copied from a vendor advisory, and a configuration someone asks "
          "about. Based solely on the wording of that statement, what does it say about the configuration? Tasks are independent."),
}


def write_packet(path, study, variant, items, letters, rnd):
    instr = {"J1": INSTR_J1, "J2": INSTR_J2, "J4": INSTR_J4}[study][variant]
    lines = [f"# Packet {path.stem}", "", instr, "", "Answer options (use the letter):"]
    labels = {"J1": list(ACTIONS), "J2": list(READINGS), "J4": list(J4_READINGS)}[study]
    texts = {"J1": ACTIONS, "J2": READING_TEXT, "J4": J4_TEXT}[study]
    for letter, label in zip(letters, labels):
        lines.append(f"- {letter}: {texts[label]}")
    lines += ["", "Return ONLY a JSON array, one object per item, in this form:",
              '[{"item": "<item id>", "answer": "<letter>", "confidence": <1-5>, "reason": "<at most 20 words>"}]',
              "Do not use any tools, files or web search. Answer every item.", ""]
    for it in items:
        lines.append(f"## Item {it['id']}")
        if study == "J1":
            lines += ["", "Notice:", "```", it["notice"], "```", "", "Your installation: " + it["context"], ""]
        elif study == "J4":
            lines += ["", "All facts of this statement: " + it["facts"], "",
                      "FIRST fact: " + it["x_text"], "SECOND fact: " + it["y_text"], ""]
        else:
            lines += ["", "Statement: " + it["statement"], "", "Configuration asked about: " + it["configuration"], ""]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", type=Path, required=True, help="key file, outside the repository")
    args = ap.parse_args()
    rnd = random.Random(SEED)
    policy = load_policy(POLICY_DIR)
    out = HERE / "packets"
    out.mkdir(exist_ok=True)
    keys = {"seed": SEED, "letters": {}, "items": {}}

    # J1: one strategy per group per packet (a packet never shows two notices for the same context)
    groups = j1_items(policy, rnd)
    controls = j1_controls()
    packets = [[] for _ in range(N_J1_PACKETS)]
    for g in groups:
        slots = rnd.sample(range(N_J1_PACKETS), len(g))
        for item, slot in zip(g, slots):
            packets[slot].append(item)
    for i, c in enumerate(controls):
        packets[i % N_J1_PACKETS].append(c)
    counter = 0
    all_j1 = []
    for p in packets:
        rnd.shuffle(p)
        for it in p:
            counter += 1
            it["id"] = f"J1-{counter:03d}"
            all_j1.append(it)
    letters_a = list("ABCDEF")
    letters_b = list("UVWXYZ")
    rnd.shuffle(letters_b)
    keys["letters"]["J1_A"] = dict(zip(letters_a, ACTIONS))
    keys["letters"]["J1_B"] = dict(zip(letters_b, ACTIONS))
    for k, p in enumerate(packets, 1):
        write_packet(out / f"J1_A{k}.md", "J1", "A", p, letters_a, rnd)
    stability = [it for it in all_j1 if it["strategy"] == "CONTROL"] + \
        rnd.sample([it for it in all_j1 if it["strategy"] != "CONTROL"], max(1, len(all_j1) // 4))
    rnd.shuffle(stability)
    write_packet(out / "J1_B1.md", "J1", "B", stability, letters_b, rnd)

    # J2
    j2 = j2_items() + [{"study": "J2", "statement": s, "configuration": c, "reference": r,
                        "source": "control", "variant": "control"} for s, c, r in J2_CONTROLS]
    rnd.shuffle(j2)
    for i, it in enumerate(j2, 1):
        it["id"] = f"J2-{i:03d}"
    letters2_a = list("ABCDE")
    letters2_b = list("PQRST")
    rnd.shuffle(letters2_b)
    keys["letters"]["J2_A"] = dict(zip(letters2_a, READINGS))
    keys["letters"]["J2_B"] = dict(zip(letters2_b, READINGS))
    write_packet(out / "J2_A1.md", "J2", "A", j2, letters2_a, rnd)
    j2_stab = [it for it in j2 if it["variant"] == "control"] + rnd.sample([it for it in j2 if it["variant"] != "control"],
                                                                          len(j2) // 4)
    rnd.shuffle(j2_stab)
    write_packet(out / "J2_B1.md", "J2", "B", j2_stab, letters2_b, rnd)

    # J4
    j4 = j4_items()
    rnd.shuffle(j4)
    for i, it in enumerate(j4, 1):
        it["id"] = f"J4-{i:03d}"
    keys["letters"]["J4_A"] = dict(zip("AB", J4_READINGS))
    keys["letters"]["J4_B"] = dict(zip("YN", J4_READINGS))
    write_packet(out / "J4_A1.md", "J4", "A", j4, list("AB"), rnd)
    j4_stab = rnd.sample(j4, len(j4) // 4)
    write_packet(out / "J4_B1.md", "J4", "B", j4_stab, list("YN"), rnd)

    for it in all_j1 + j2 + j4:
        keys["items"][it["id"]] = {k: v for k, v in it.items() if k not in ("notice", "context", "id", "facts")}
    blob = json.dumps(keys, indent=1, sort_keys=True).encode("utf-8")
    args.keys.parent.mkdir(parents=True, exist_ok=True)
    args.keys.write_bytes(blob)
    manifest = {"key_sha256": hashlib.sha256(blob).hexdigest(),
                "packets": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.glob("*.md"))},
                "j1_items": len(all_j1), "j1_controls": len(controls), "j1_stability_items": len(stability),
                "j2_items": len(j2), "j2_stability_items": len(j2_stab),
                "j4_items": len(j4), "j4_stability_items": len(j4_stab)}
    (HERE / "packets_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
