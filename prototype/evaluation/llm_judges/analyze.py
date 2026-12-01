#!/usr/bin/env python3
"""Analyse the LLM-judge answers exactly as pre-registered (PREREGISTRATION.md).

Answers: one JSON array per family and packet, file name <family>_<packet>.json,
e.g. claude_J1_A1.json, gemini_J2_B1.json. Each element: {"item", "answer", ...}.

Usage (from prototype/):
  python evaluation/llm_judges/analyze.py --keys keys.json --answers answers/ --out results/
"""
from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path

GATE = 0.90
KAPPA_MIN = 0.40


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(p, 3), round(max(0, c - h), 3), round(min(1, c + h), 3)]


def cohen(a: list, b: list):
    n = len(a)
    if n == 0:
        return None
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return round((po - pe) / (1 - pe), 3) if pe < 1 else 1.0


def fleiss(rows: list):
    """rows: list of label lists (one label per rater)."""
    if not rows:
        return None
    m = len(rows[0])
    cats = sorted({x for r in rows for x in r})
    n = len(rows)
    p_j = {c: sum(r.count(c) for r in rows) / (n * m) for c in cats}
    P_i = [(sum(r.count(c) ** 2 for c in cats) - m) / (m * (m - 1)) for r in rows]
    pbar, pe = sum(P_i) / n, sum(v * v for v in p_j.values())
    return round((pbar - pe) / (1 - pe), 3) if pe < 1 else 1.0


def mcnemar(b: int, c: int):
    """Exact two-sided McNemar p-value from discordant counts b, c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return round(min(1.0, 2 * p), 4)


def load_answers(keys, folder: Path):
    """family -> packet -> item -> label."""
    out = defaultdict(dict)
    for f in sorted(folder.glob("*.json")):
        m = re.match(r"(?P<fam>[a-z0-9]+)_(?P<pkt>J[124]_[ABC]\d+)\.json$", f.name)
        if not m:
            continue
        study, variant = m["pkt"].split("_")[0], m["pkt"].split("_")[1][0]
        letters = keys["letters"][f"{study}_{variant}"]
        raw = json.loads(f.read_text(encoding="utf-8"))
        out[m["fam"]][m["pkt"]] = {a["item"]: letters.get(str(a["answer"]).strip().upper()[:1], "invalid") for a in raw}
    return out


def merged(answers, fam, study, variant):
    res = {}
    for pkt, items in answers[fam].items():
        if pkt.startswith(f"{study}_{variant}"):
            res.update(items)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", type=Path, required=True)
    ap.add_argument("--keys2", type=Path, nargs="*", default=[],
                    help="further key files (Amendment 2: keys_j2c.json for packet J2_C1)")
    ap.add_argument("--answers", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    keys = json.loads(a.keys.read_text(encoding="utf-8"))
    for extra in a.keys2:
        k2 = json.loads(extra.read_text(encoding="utf-8"))
        keys["letters"].update(k2["letters"])
        keys["items"].update(k2["items"])
    items = keys["items"]
    answers = load_answers(keys, a.answers)
    fams = sorted(answers)
    res = {"families": fams, "gate": GATE, "kappa_min": KAPPA_MIN}

    # ---- gates on control items
    res["controls"] = {}
    admitted = []
    for fam in fams:
        acc = {}
        original_ok = True
        for study, truth in (("J1", "author_action"), ("J2", "reference")):
            got = merged(answers, fam, study, "A")
            ctrl = [i for i, k in items.items() if k["study"] == study and
                    (k.get("strategy") == "CONTROL" or k.get("variant") == "control")]
            n = sum(1 for i in ctrl if i in got)
            k_orig = sum(1 for i in ctrl if got.get(i) == items[i][truth])
            # Amendment 1 (PREREGISTRATION.md): the product-mismatch control of J1 is
            # ambiguous between "contact the manufacturer" and "no action"; both count.
            k_ = sum(1 for i in ctrl if got.get(i) == items[i][truth] or
                     (study == "J1" and items[i][truth] == "contact_manufacturer" and got.get(i) == "no_action"))
            acc[study] = {"correct": k_, "correct_original_rule": k_orig, "answered": n, "of": len(ctrl),
                          "accuracy": round(k_ / n, 3) if n else None,
                          "accuracy_original_rule": round(k_orig / n, 3) if n else None}
            original_ok = original_ok and n and k_orig / n >= GATE
        ok = all(v["accuracy"] is not None and v["accuracy"] >= GATE for v in acc.values())
        res["controls"][fam] = {**acc, "admitted": ok, "admitted_under_original_rule": bool(original_ok)}
        if ok:
            admitted.append(fam)
    res["admitted"] = admitted

    # ---- J1 primary: D_LLM(V,k) = D_LLM(FULL,k), per family and strategy
    groups = defaultdict(dict)
    for i, k in items.items():
        if k["study"] == "J1" and k["strategy"] != "CONTROL":
            groups[(k["case"], k["recipient"], k["context_id"])][k["strategy"]] = i
    res["J1"] = {"groups": len(groups), "by_family": {}}
    agree_tab = {}
    for fam in admitted:
        got = merged(answers, fam, "J1", "A")
        per = {}
        agree_tab[fam] = {}
        for strategy in ("PERMITTED_MAX", "CEI", "TEMPLATE", "STATUS_ONLY"):
            hits = n = author = under = 0
            vec = {}
            for g, ids in groups.items():
                if strategy not in ids or "FULL" not in ids or ids[strategy] not in got or ids["FULL"] not in got:
                    continue
                n += 1
                same = got[ids[strategy]] == got[ids["FULL"]]
                hits += same
                vec[g] = same
                author += got[ids[strategy]] == items[ids[strategy]]["author_action"]
                under += (got[ids[strategy]] == "no_action" and items[ids[strategy]]["author_action"] != "no_action")
            agree_tab[fam][strategy] = vec
            per[strategy] = {"n": n, "agrees_with_FULL": wilson(hits, n), "agrees_with_author_model": wilson(author, n),
                             "unwarranted_no_action": under}
        full_vs_author = [got[ids["FULL"]] == items[ids["FULL"]]["author_action"]
                          for ids in groups.values() if "FULL" in ids and ids["FULL"] in got]
        per["FULL_vs_author_model"] = wilson(sum(full_vs_author), len(full_vs_author))
        tests = {}
        for other in ("TEMPLATE", "STATUS_ONLY", "PERMITTED_MAX"):
            common = set(agree_tab[fam]["CEI"]) & set(agree_tab[fam][other])
            b = sum(agree_tab[fam]["CEI"][g] and not agree_tab[fam][other][g] for g in common)
            c = sum(not agree_tab[fam]["CEI"][g] and agree_tab[fam][other][g] for g in common)
            tests[f"CEI_vs_{other}"] = {"pairs": len(common), "cei_only": b, "other_only": c, "p_mcnemar": mcnemar(b, c)}
        # Descriptive breakdown of the published J1 packets. Multiple contexts
        # per recipient and all three families reading the same cases are clustered.
        cei, template = agree_tab[fam]["CEI"], agree_tab[fam]["TEMPLATE"]
        matched = sorted(cei.keys() & template.keys())
        per["case_breakdown"] = {}
        for case_id in sorted({g[0] for g in matched}):
            case_contexts = [g for g in matched if g[0] == case_id]
            per["case_breakdown"][case_id] = {
                "contexts": len(case_contexts),
                "cei_agrees_with_full": sum(cei[g] for g in case_contexts),
                "template_agrees_with_full": sum(template[g] for g in case_contexts),
            }
        per["profile_breakdown"] = {
            "recipient_profiles": len({g[:2] for g in matched}),
            "profiles_with_different_agreement": len({g[:2] for g in matched if cei[g] != template[g]}),
        }
        per["mcnemar"] = tests
        res["J1"]["by_family"][fam] = per

    # ---- agreement between families (variant A, all non-control J1 items and J2 items)
    res["agreement"] = {}
    for study in ("J1", "J2", "J4"):
        ids = [i for i, k in items.items() if k["study"] == study and k.get("strategy") != "CONTROL"
               and k.get("variant") != "control"]
        maps = {f: merged(answers, f, study, "A") for f in admitted}
        common = [i for i in ids if all(i in maps[f] for f in admitted)]
        entry = {"items": len(common)}
        if len(admitted) >= 2:
            entry["pairwise_cohen"] = {f"{x}-{y}": cohen([maps[x][i] for i in common], [maps[y][i] for i in common])
                                       for x, y in combinations(admitted, 2)}
        if len(admitted) >= 3:
            entry["fleiss"] = fleiss([[maps[f][i] for f in admitted] for i in common])
        vals = [v for v in [entry.get("fleiss")] + list(entry.get("pairwise_cohen", {}).values()) if v is not None]
        entry["conclusive"] = bool(vals) and min(vals) >= KAPPA_MIN
        res["agreement"][study] = entry

    # ---- stability: variant B against variant A, per family
    res["stability"] = {}
    for fam in admitted:
        res["stability"][fam] = {}
        for study in ("J1", "J2", "J4"):
            A, B = merged(answers, fam, study, "A"), merged(answers, fam, study, "B")
            common = [i for i in B if i in A]
            res["stability"][fam][study] = {"items": len(common),
                                            "same_answer": wilson(sum(A[i] == B[i] for i in common), len(common)),
                                            "cohen": cohen([A[i] for i in common], [B[i] for i in common])}

    # ---- J2: how readers interpret omitted qualifiers
    res["J2"] = {}
    for fam in admitted:
        got = merged(answers, fam, "J2", "A")
        rows = defaultdict(lambda: [0, 0, 0])   # variant -> [n, extends, no_statement]
        match = [0, 0]
        for i, k in items.items():
            if k["study"] != "J2" or k["variant"] == "control" or i not in got:
                continue
            match[0] += got[i] == k["reference"]
            match[1] += 1
        # extension test: items whose configuration lies outside the original qualifier
        for i, k in items.items():
            if k["study"] != "J2" or k["variant"] in ("control", "qualified") or i not in got:
                continue
            original = next((j for j, kk in items.items() if kk["study"] == "J2" and kk["variant"] == "qualified"
                             and kk["source"] == k["source"] and kk["configuration"] == k["configuration"]), None)
            if original is None or items[original]["reference"] != "no_statement":
                continue
            r = rows[k["variant"]]
            r[0] += 1
            r[1] += got[i] == k["reference"]
            r[2] += got[i] == "no_statement"
        res["J2"][fam] = {"matches_scope_semantics": wilson(match[0], match[1]),
                          "omission_extends_claim": {v: {"n": r[0], "reads_claim_as_covering": wilson(r[1], r[0]),
                                                         "reads_no_statement": wilson(r[2], r[0])}
                                                     for v, r in rows.items()}}
    # ---- J2C (Amendment 2): software-supply-chain statements, packet J2_C1.
    # Reported for every admitted family that also answers >= 90% of the J2C controls.
    j2c = {i: k for i, k in items.items() if k["study"] == "J2C"}
    if j2c:
        res["J2C"] = {"items": len(j2c)}
        j2c_fams = []
        for fam in admitted:
            got = merged(answers, fam, "J2", "C")
            if not got:
                continue
            ctrl = [i for i, k in j2c.items() if k["variant"] == "control"]
            n_ctrl = sum(1 for i in ctrl if i in got)
            k_ctrl = sum(1 for i in ctrl if got.get(i) == j2c[i]["reference"])
            ok = bool(n_ctrl) and k_ctrl / n_ctrl >= GATE
            match = [0, 0]
            ext = [0, 0, 0]          # shortened statement, configuration outside the original qualifier
            for i, k in j2c.items():
                if k["variant"] == "control" or i not in got:
                    continue
                match[0] += got[i] == k["reference"]
                match[1] += 1
                if k["variant"] == "no_version":
                    ext[0] += 1
                    ext[1] += got[i] == k["reference"]
                    ext[2] += got[i] == "no_statement"
            res["J2C"][fam] = {"controls": {"correct": k_ctrl, "answered": n_ctrl, "of": len(ctrl)}, "admitted": ok,
                               "matches_scope_semantics": wilson(match[0], match[1]),
                               "shortened_reads_claim_as_covering": wilson(ext[1], ext[0]),
                               "shortened_reads_no_statement": wilson(ext[2], ext[0])}
            if ok:
                j2c_fams.append(fam)
        ids = [i for i, k in j2c.items() if k["variant"] != "control"]
        maps = {f: merged(answers, f, "J2", "C") for f in j2c_fams}
        common = [i for i in ids if all(i in maps[f] for f in j2c_fams)]
        entry = {"families": j2c_fams, "items": len(common)}
        if len(j2c_fams) >= 2:
            entry["pairwise_cohen"] = {f"{x}-{y}": cohen([maps[x][i] for i in common], [maps[y][i] for i in common])
                                       for x, y in combinations(j2c_fams, 2)}
        if len(j2c_fams) >= 3:
            entry["fleiss"] = fleiss([[maps[f][i] for f in j2c_fams] for i in common])
        vals = [v for v in [entry.get("fleiss")] + list(entry.get("pairwise_cohen", {}).values()) if v is not None]
        entry["conclusive"] = bool(vals) and min(vals) >= KAPPA_MIN
        res["agreement"]["J2C"] = entry

    # ---- J4: declared references against the readers' judgement
    res["J4"] = {}
    j4 = [i for i, k in items.items() if k["study"] == "J4"]
    for fam in admitted:
        got = merged(answers, fam, "J4", "A")
        n = [i for i in j4 if i in got]
        tp = sum(got[i] == "requires" and items[i]["reference"] == "requires" for i in n)
        fn = sum(got[i] == "independent" and items[i]["reference"] == "requires" for i in n)
        fp = sum(got[i] == "requires" and items[i]["reference"] == "independent" for i in n)
        res["J4"][fam] = {"items": len(n), "agrees_with_declared": wilson(sum(got[i] == items[i]["reference"] for i in n), len(n)),
                          "declared_edge_confirmed": tp, "declared_edge_disputed": fn, "extra_edge_suggested": fp,
                          "cohen_vs_declared": cohen([got[i] for i in n], [items[i]["reference"] for i in n])}
    if admitted:
        maps = {f: merged(answers, f, "J4", "A") for f in admitted}
        common = [i for i in j4 if all(i in maps[f] for f in admitted)]
        res["J4"]["panel_disagrees_with_declared"] = [
            {"item": i, **{k: items[i][k] for k in ("case", "claim", "x", "y", "reference")}}
            for i in common if Counter(maps[f][i] for f in admitted).most_common(1)[0][0] != items[i]["reference"]
            and Counter(maps[f][i] for f in admitted).most_common(1)[0][1] * 2 > len(admitted)]

    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "judge_results.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
