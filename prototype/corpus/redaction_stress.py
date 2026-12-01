"""Redaction stress test on public CSAF advisories (Chapter 5, E4).

Question: if a sender shortens a published status statement by dropping its
version qualifier (R1), its product-name level (R2: claim about the product
family) or everything below the vendor (R3), does the shortened statement
still say only what the advisory supports?

For every vulnerability of every CSAF 2.0 advisory, each product id with a
product status is a *statement* (vendor, family, product name, version or
range, status). A redaction widens the statement to all products sharing
the kept prefix. The widened statement is classified against the *other*
statements of the same vulnerability and advisory (deterministic, no
annotation):

  understated  it now covers a listed product with a more cautious status
               (e.g. "fixed" over versions listed as known_affected)
  overstated   it now covers a listed product with a less cautious status
               (e.g. "affected" over versions listed as fixed)
  relabelled   it now covers a listed product with a different status of
               equal caution (fixed vs. known_not_affected)
  unlisted     the dropped qualifier was bounded (R1), or the claim names a
               whole family or vendor (R2, R3), so the statement now also
               speaks about versions or products the advisory does not list
               (open world)

A redaction is *unfaithful* if any of these holds. The earlier closed-world
rank check (caution comparison over listed products only) detects only
"understated"; the share it would accept is reported separately.

Usage: python -I redaction_stress.py <csaf_files/OT/white> <out_dir> [<from_year>]
"""
from __future__ import annotations

import csv
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path

STATUS = {"known_affected": "affected", "first_affected": "affected", "last_affected": "affected",
          "known_not_affected": "not_affected", "fixed": "fixed", "first_fixed": "fixed",
          "under_investigation": "under_investigation"}
RANK = {"affected": 2, "under_investigation": 1, "not_affected": 0, "fixed": 0}
UNBOUNDED = re.compile(r"^\s*(vers:[a-z]+/\*|\*|all( versions)?)\s*$", re.I)


def products(doc: dict) -> dict:
    """product_id -> (vendor, family, name, version qualifier or None)."""
    out = {}

    def walk(nodes, vendor=None, family=None, name=None):
        for b in nodes or []:
            cat, nm = b.get("category"), b.get("name")
            v, f, n = vendor, family, name
            qual = None
            if cat == "vendor":
                v = nm
            elif cat == "product_family":
                f = nm
            elif cat == "product_name":
                n = nm
            elif cat in ("product_version", "product_version_range", "service_pack", "patch_level"):
                qual = None if UNBOUNDED.match(nm or "") else nm
            if "product" in b:
                pid = b["product"].get("product_id")
                if pid:
                    out[pid] = (v, f, n or b["product"].get("name"), qual)
            walk(b.get("branches"), v, f, n)

    tree = doc.get("product_tree") or {}
    walk(tree.get("branches"))
    for fpn in tree.get("full_product_names") or []:
        if fpn.get("product_id") and fpn["product_id"] not in out:
            out[fpn["product_id"]] = (None, None, fpn.get("name"), None)
    return out


KEYS = {"R1": lambda p: (p[0], p[1], p[2]),      # drop version qualifier
        "R2": lambda p: (p[0], p[1]),            # claim about the product family (or vendor if none)
        "R3": lambda p: (p[0],)}                 # claim about everything from the vendor


def redact(statements: list, rule: str) -> list:
    """Classify every statement of one vulnerability under one redaction rule."""
    key = KEYS[rule]
    out = []
    for i, (pid, prod, status) in enumerate(statements):
        # R1 speaks about unlisted versions iff the dropped qualifier was bounded;
        # family- and vendor-wide claims (R2, R3) always cover unlisted products.
        dropped_bounded = (prod[3] is not None) if rule == "R1" else True
        if rule == "R2" and prod[1] is None:
            k = (prod[0],)          # no product_family level: the family claim is the vendor claim
            same = [s for s in statements if (s[1][0],) == k]
        else:
            k = key(prod)
            same = [s for s in statements if key(s[1]) == k]
        others = [s for s in same if s[0] != pid]
        flags = set()
        for _, _, st in others:
            if RANK[st] > RANK[status]:
                flags.add("understated")
            elif RANK[st] < RANK[status]:
                flags.add("overstated")
            elif st != status:
                flags.add("relabelled")
        if dropped_bounded:
            flags.add("unlisted")
        out.append(flags)
    return out


def main() -> None:
    src, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
    from_year = sys.argv[3] if len(sys.argv) > 3 else "2023"
    out_dir.mkdir(parents=True, exist_ok=True)
    rows, examples = [], []
    adv = Counter()
    for path in sorted(src.rglob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        d = doc.get("document") if isinstance(doc, dict) else None
        if not d or d.get("csaf_version") != "2.0":
            continue
        year = ((d.get("tracking") or {}).get("initial_release_date") or "")[:4]
        if year < from_year:
            continue
        prods = products(doc)
        advisory_flags = {r: set() for r in KEYS}
        n_statements = 0
        for v in doc.get("vulnerabilities") or []:
            statements = []
            for group, ids in (v.get("product_status") or {}).items():
                if group not in STATUS:
                    continue
                for pid in ids or []:
                    if pid in prods:   # products combined via relationships are skipped
                        statements.append((pid, prods[pid], STATUS[group]))
            if not statements:
                continue
            n_statements += len(statements)
            per_rule = {r: redact(statements, r) for r in KEYS}
            for i, (pid, prod, status) in enumerate(statements):
                row = {"advisory": (d.get("tracking") or {}).get("id", path.stem), "year": year,
                       "cve": v.get("cve", ""), "product_id": pid, "vendor": prod[0], "family": prod[1],
                       "product": prod[2], "qualifier": prod[3] or "", "status": status}
                for r in KEYS:
                    fl = per_rule[r][i]
                    for f in ("understated", "overstated", "relabelled", "unlisted"):
                        row[f"{r}_{f}"] = f in fl
                    row[f"{r}_unfaithful"] = bool(fl)
                    advisory_flags[r] |= fl
                rows.append(row)
        if n_statements:
            adv["advisories"] += 1
            for r in KEYS:
                for f in advisory_flags[r]:
                    adv[f"{r}_{f}"] += 1
                if advisory_flags[r]:
                    adv[f"{r}_unfaithful"] += 1
                if advisory_flags[r] and advisory_flags[r] <= {"overstated", "relabelled", "unlisted"} \
                        and "understated" not in advisory_flags[r]:
                    adv[f"{r}_closed_world_accepts_all"] += 1
    with (out_dir / "statements.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    n = len(rows)
    summary = {"from_year": from_year, "advisories": adv["advisories"], "statements": n,
               "statements_by_status": dict(Counter(r["status"] for r in rows)),
               "statements_with_bounded_version_qualifier": sum(1 for r in rows if r["qualifier"]),
               "rules": {}}
    # size of the selection problem: statements about one product (family, or
    # product name where no family is given) per vulnerability (E5)
    per = sorted(Counter((r["advisory"], r["cve"], r["vendor"], r["family"] or r["product"])
                         for r in rows).values())
    summary["statements_per_product_and_vulnerability"] = {
        "groups": len(per), "median": per[len(per) // 2], "p99": per[int(0.99 * len(per))],
        "max": per[-1], "share_at_most_20": round(sum(x <= 20 for x in per) / len(per), 5)}
    for r in KEYS:
        unf = [x for x in rows if x[f"{r}_unfaithful"]]
        summary["rules"][r] = {
            "statements_unfaithful": len(unf),
            "statements_understated": sum(x[f"{r}_understated"] for x in rows),
            "statements_overstated": sum(x[f"{r}_overstated"] for x in rows),
            "statements_relabelled": sum(x[f"{r}_relabelled"] for x in rows),
            "statements_unlisted": sum(x[f"{r}_unlisted"] for x in rows),
            "statements_unfaithful_but_accepted_by_closed_world_check":
                sum(1 for x in unf if not x[f"{r}_understated"]),
            "advisories_unfaithful": adv[f"{r}_unfaithful"],
            "advisories_understated": adv[f"{r}_understated"],
            "advisories_overstated": adv[f"{r}_overstated"],
            "advisories_unlisted": adv[f"{r}_unlisted"],
            "advisories_negative_or_fixed_understated": len({x["advisory"] for x in rows
                                                             if x[f"{r}_understated"] and x["status"] in ("fixed", "not_affected")}),
            "understated_by_status": dict(Counter(x["status"] for x in rows if x[f"{r}_understated"])),
            "negative_or_fixed_understated_by_vendor": dict(Counter(
                x["vendor"] for x in rows
                if x[f"{r}_understated"] and x["status"] in ("fixed", "not_affected")).most_common()),
        }
    # 20 random R1 cases for manual verification (fixed seed)
    rnd = random.Random(20261119)
    sample = rnd.sample([x for x in rows if x["R1_unfaithful"] and (x["R1_understated"] or x["R1_overstated"])], 10) + \
        rnd.sample([x for x in rows if x["R1_unfaithful"] and not (x["R1_understated"] or x["R1_overstated"])], 10)
    with (out_dir / "manual_check_sample.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(sample[0]) + ["manual_check"])
        w.writeheader()
        for x in sample:
            w.writerow({**x, "manual_check": ""})
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
