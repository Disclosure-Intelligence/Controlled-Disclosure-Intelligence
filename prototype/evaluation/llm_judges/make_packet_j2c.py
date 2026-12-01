#!/usr/bin/env python3
"""Build the software-supply-chain J2 packet J2_C1 (Amendment 2, PREREGISTRATION.md).

Same question as J2: what does one status statement, read literally, assert
about one configuration? Here the statements are real `fixed` and
`not_affected` statements about a component inside a product from the
Red Hat and SUSE CSAF VEX documents used in E4b. Each statement appears in
its published form and with its version qualifiers removed (redaction R1),
asked about (a) a version of the same product line for which the same
document lists the component as affected and (b) a version of the product
line the document does not list for this component.

Selection is deterministic (seed 20261120): per vendor three `fixed` and two
`not_affected` statements from CVEs of 2023 or later whose product line has
a listed affected sibling, at most one statement per component.

Writes packets/J2_C1.md, j2c_software_statements.json (the selected public
statements, committed) and the hidden key file given with --keys.

Usage (from prototype/):
  python evaluation/llm_judges/make_packet_j2c.py --redhat <csaf_vex_*.tar.zst> --suse <csaf-vex.tar.bz2> --keys <outside/keys_j2c.json>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "corpus"))
sys.path.insert(0, str(HERE))
from redaction_stress_vex import CVE_FILE, ST, documents, statements_of  # noqa: E402
from make_packets import INSTR_J2, READINGS, READING_TEXT, STATUS_WORD  # noqa: E402

SEED = 20261120
LINES = {"redhat": {"enterprise-linux": "Red Hat Enterprise Linux"},
         "suse": {"sles": "SUSE Linux Enterprise Server"}}
UNLISTED = {"redhat": ["Red Hat Enterprise Linux 10", "Red Hat Enterprise Linux 9", "Red Hat Enterprise Linux 8",
                       "Red Hat Enterprise Linux 7"],
            "suse": ["SUSE Linux Enterprise Server 16.0", "SUSE Linux Enterprise Server 15 SP7",
                     "SUSE Linux Enterprise Server 15 SP6", "SUSE Linux Enterprise Server 12 SP5"]}
CONTROLS = [("Component: libalpha, version 2.4, in Product-X 3. Status: Not affected.", "libalpha, version 2.4, in Product-X 3", "not_affected"),
            ("Component: libalpha, version 2.4, in Product-X 3. Status: Not affected.", "libbeta, version 1.0, in Product-X 3", "no_statement"),
            ("Component: libgamma, version 7.1, in Product-Y 2. Status: Affected.", "libgamma, version 7.1, in Product-Y 2", "affected"),
            ("Component: libgamma, version 7.1, in Product-Y 2. Status: Fixed.", "libdelta, version 7.1, in Product-Y 2", "no_statement"),
            ("Component: libdelta, version 3.0, in Product-Z 1. Status: Under investigation.", "libdelta, version 3.0, in Product-Z 1", "under_investigation"),
            ("Component: libdelta, version 3.0, in Product-Z 1. Status: Fixed.", "libdelta, version 3.0, in Product-Z 1", "fixed")]


def major(name: str):
    """Major release of a product stream name: RHEL 9 / (v.9.4) -> 9, SLES 15 SP5 -> 15."""
    m = re.search(r"\(v\.\s*(\d+)", name) or re.search(r"(?:Linux|Server)\s+(\d+)", name)
    return m.group(1) if m else None


def stream_names(doc: dict) -> dict:
    out = {}

    def walk(nodes):
        for b in nodes or []:
            if b.get("category") == "product_name" and "product" in b:
                out[b["product"]["product_id"]] = b["product"].get("name") or b["name"]
            walk(b.get("branches"))
    walk((doc.get("product_tree") or {}).get("branches"))
    return out


def candidates(vendor: str, archive: Path):
    lines = LINES[vendor]
    for name, raw in documents(archive):
        if int(CVE_FILE.search(name).group(1)) < 2023:
            continue
        try:
            doc = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(doc, dict) or not doc.get("product_tree"):
            continue
        names = stream_names(doc)
        for cve, st in statements_of(doc, vendor).items():
            by_comp = {}
            for s in st:
                if s[1] in lines:
                    by_comp.setdefault((s[0], s[1]), []).append(s)
            for (comp, line), group in by_comp.items():
                key = lambda o: tuple("" if x is None else str(x) for x in o)
                affected = sorted((o for o in group if o[ST] == "affected" and o[2] in names), key=key)
                if not affected:
                    continue
                majors = {major(names.get(o[2], o[2])) for o in group}
                unlisted = next((u for u in UNLISTED[vendor] if major(u) not in majors), None)
                if unlisted is None:
                    continue
                for s in sorted(group, key=key):
                    if s[ST] in ("fixed", "not_affected") and s[2] in names:
                        own = major(names[s[2]])
                        sib = next((o for o in affected if major(names[o[2]]) not in (None, own)), None)
                        if own is None or sib is None:
                            continue
                        yield {"vendor": vendor, "document": name.split("/")[-1], "cve": cve, "component": comp,
                               "line": lines[line], "stream": names[s[2]], "version": s[3], "status": s[ST],
                               "sibling_stream": names[sib[2]], "sibling_version": sib[3],
                               "sibling_status": sib[ST], "unlisted_stream": unlisted}


def pick(cands: list, rnd: random.Random) -> list:
    out, used = [], set()
    for status, k in (("fixed", 3), ("not_affected", 2)):
        pool = sorted((c for c in cands if c["status"] == status), key=lambda c: (c["cve"], c["component"], c["stream"]))
        rnd.shuffle(pool)
        for c in pool:
            if len([x for x in out if x["status"] == status]) == k:
                break
            if c["component"] in used:
                continue
            used.add(c["component"])
            out.append(c)
    return out


def items_for(s: dict) -> list:
    ver = f", version {s['version']}" if s["version"] else ""
    word = STATUS_WORD[s["status"]]
    published = f"Component: {s['component']}{ver}, in {s['stream']}. Status: {word}."
    shortened = f"Component: {s['component']}, in {s['line']}. Status: {word}."
    sib_ver = f", version {s['sibling_version']}" if s["sibling_version"] else ""
    configs = [f"{s['component']}{sib_ver}, in {s['sibling_stream']}", f"{s['component']}, in {s['unlisted_stream']}"]
    out = []
    for text, variant in ((published, "qualified"), (shortened, "no_version")):
        for cfg in configs:
            out.append({"study": "J2C", "statement": text, "configuration": cfg,
                        "reference": "no_statement" if variant == "qualified" else s["status"],
                        "source": f"{s['vendor']} {s['cve']} {s['component']}", "variant": variant})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--redhat", type=Path, required=True)
    ap.add_argument("--suse", type=Path, required=True)
    ap.add_argument("--keys", type=Path, required=True, help="hidden key file, outside the repository")
    a = ap.parse_args()
    rnd = random.Random(SEED)
    chosen = []
    for vendor, archive in (("redhat", a.redhat), ("suse", a.suse)):
        chosen += pick(list(candidates(vendor, archive)), rnd)
    (HERE / "j2c_software_statements.json").write_text(json.dumps(chosen, indent=1) + "\n", encoding="utf-8")
    items = [it for s in chosen for it in items_for(s)] + \
        [{"study": "J2C", "statement": t, "configuration": c, "reference": r, "source": "control", "variant": "control"}
         for t, c, r in CONTROLS]
    rnd.shuffle(items)
    for i, it in enumerate(items, 1):
        it["id"] = f"J2C-{i:03d}"
    letters = list("ABCDE")
    lines = ["# Packet J2_C1", "", INSTR_J2["A"], "", "Answer options (use the letter):"]
    lines += [f"- {l}: {READING_TEXT[r]}" for l, r in zip(letters, READINGS)]
    lines += ["", "Return ONLY a JSON array, one object per item, in this form:",
              '[{"item": "<item id>", "answer": "<letter>", "confidence": <1-5>, "reason": "<at most 20 words>"}]',
              "Do not use any tools, files or web search. Answer every item.", ""]
    for it in items:
        lines += [f"## Item {it['id']}", "", "Statement: " + it["statement"], "",
                  "Configuration asked about: " + it["configuration"], ""]
    packet = HERE / "packets" / "J2_C1.md"
    packet.write_text("\n".join(lines) + "\n", encoding="utf-8")
    keys = {"seed": SEED, "letters": {"J2_C": dict(zip(letters, READINGS))},
            "items": {it["id"]: {k: v for k, v in it.items() if k != "id"} for it in items}}
    a.keys.write_text(json.dumps(keys, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"statements": len(chosen), "items": len(items),
                      "packet_sha256": hashlib.sha256(packet.read_bytes()).hexdigest(),
                      "key_sha256": hashlib.sha256(a.keys.read_bytes()).hexdigest()}, indent=1))


if __name__ == "__main__":
    main()
