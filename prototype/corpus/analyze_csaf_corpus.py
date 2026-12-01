"""How often do public ICS/OT advisories contain conditional or differentiated claims?

Input: a directory of CSAF 2.0 JSON advisories (e.g. a sparse clone of
https://github.com/cisagov/CSAF, csaf_files/OT/white). Every JSON file whose
document.csaf_version is 2.0 is analysed; feeds and other files are skipped.

Per advisory we record:
  products        number of product ids in product_status (all vulnerabilities)
  ranges          product tree contains a product_version_range branch
  mixed_status    at least two different product status groups are used
  not_affected    known_not_affected used
  investigating   under_investigation used
  fixed_listed    fixed used
  interim         a mitigation or workaround remediation is offered
  fix             a vendor_fix remediation is offered
  no_fix          some known_affected product has no vendor_fix, or a
                  no_fix_planned / none_available remediation exists
  interim_only    some known_affected product has no installable fix (see
                  no_update_fix) but another remediation text, e.g. a
                  mitigation or workaround
  flags           VEX flags are present (justified not-affected statements)
  no_update_fix   some known_affected product has no remediation, of any
                  category, whose text offers an installable fix (update or
                  upgrade to a version, "fixed in version", install a patch);
                  texts saying a fix is not available are excluded
and aggregate overall and by publication year. Product-level counts are
reported as well. Remediation categories in this corpus are coded
inconsistently, so remediation-based features are indicative only.

Usage: python analyze_csaf_corpus.py <dir> [<out_dir>]
"""
from __future__ import annotations

import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

GROUPS = ("first_affected", "known_affected", "last_affected", "known_not_affected",
          "fixed", "first_fixed", "recommended", "under_investigation")
AFFECTED = ("first_affected", "known_affected", "last_affected")
FEATURES = ("ranges", "multi_product", "mixed_status", "not_affected", "investigating", "fixed_listed",
            "flags", "no_update_fix", "interim_only", "fix", "interim", "no_fix")
# A remediation text that offers an installable fix, whatever its category.
# CISA codes many update instructions as "mitigation" and some non-fixes
# ("vendor did not respond") as "vendor_fix", so the category is not used.
FIX_TEXT = re.compile(
    r"(?:\b(?:update|upgrade|migrate)\w*\b[^.;]{0,80}?(?:\bv(?:ersion)?\s*\.?\s*\d|\b\d+\.\d|\b[a-z]{1,3}\d+|\blatest\b|\bnewer\b|\blater\b|\bfixed\b|\bpatched\b)"
    r"|\b(?:corrected|fixed|resolved|addressed|remediated|patched)\b[^.;]{0,40}?\bin\s+(?:the\s+)?(?:v(?:ersion)?|release|firmware|update|patch|\d)"
    r"|\b(?:released|provides?|provided|includes?|published)\b[^.;]{0,60}?\b(?:fix|patch|firmware|version|update)"
    r"|\b(?:install|apply)\w*\s+(?:the\s+)?(?:\w+\s+){0,3}(?:patch|update|hotfix|security\s+fix))",
    re.I)
NOT_FIX = re.compile(r"\b(?:under development|not (?:yet )?(?:available|released)|no (?:fix|patch|update)|"
                     r"will not|did not respond|end[- ]of[- ]life|no longer supported|not plan)", re.I)


def has_range(branches) -> bool:
    for b in branches or []:
        if b.get("category") == "product_version_range" or has_range(b.get("branches")):
            return True
    return False


def analyse(doc: dict) -> dict:
    vulns = doc.get("vulnerabilities") or []
    used, products = set(), set()
    affected, fixed_for, interim_for, update_for, other_for = set(), set(), set(), set(), set()
    cats, flags = set(), False
    for v in vulns:
        ps = v.get("product_status") or {}
        for g in GROUPS:
            ids = ps.get(g) or []
            if ids:
                used.add("affected" if g in AFFECTED else ("fixed" if g == "first_fixed" else g))
                products.update(ids)
            if g in AFFECTED:
                affected.update(ids)
        for r in v.get("remediations") or []:
            cats.add(r.get("category"))
            ids = set(r.get("product_ids") or [])
            if r.get("category") == "vendor_fix":
                fixed_for |= ids
            text = r.get("details") or ""
            if FIX_TEXT.search(text) and not NOT_FIX.search(text):
                update_for |= ids
            elif r.get("category") in ("mitigation", "workaround", "vendor_fix") and not NOT_FIX.search(text):
                other_for |= ids
            elif r.get("category") in ("mitigation", "workaround"):
                interim_for |= ids
        flags = flags or bool(v.get("flags"))
    unfixed = affected - fixed_for
    return {
        "products": len(products),
        "ranges": has_range((doc.get("product_tree") or {}).get("branches")),
        "mixed_status": len(used) >= 2,
        "not_affected": "known_not_affected" in used,
        "investigating": "under_investigation" in used,
        "fixed_listed": "fixed" in used,
        "interim": bool(cats & {"mitigation", "workaround"}),
        "fix": "vendor_fix" in cats,
        "no_fix": bool(unfixed) or bool(cats & {"no_fix_planned", "none_available"}),
        "no_update_fix": bool(affected - update_for),
        "interim_only": bool((affected - update_for) & other_for),
        "affected_products": len(affected),
        "affected_no_update_fix": len(affected - update_for),
        "flags": flags,
        "multi_product": len(products) >= 2,
    }


def main() -> None:
    src = Path(sys.argv[1])
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("corpus_out")
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for path in sorted(src.rglob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        d = doc.get("document") if isinstance(doc, dict) else None
        if not d or d.get("csaf_version") != "2.0":
            continue
        tracking = d.get("tracking") or {}
        row = {"file": str(path.relative_to(src)), "id": tracking.get("id", ""),
               "year": (tracking.get("initial_release_date") or "")[:4],
               "publisher": (d.get("publisher") or {}).get("name", ""),
               "category": d.get("category", "")}
        row.update(analyse(doc))
        rows.append(row)
    with (out / "advisories.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    def share(sub, key):
        return 100.0 * sum(1 for r in sub if r[key]) / len(sub) if sub else 0.0

    with_status = [r for r in rows if r["products"] > 0]
    lines = ["# Conditional and differentiated claims in public CSAF advisories", "",
             f"Advisories analysed: {len(rows)} (with product status: {len(with_status)})", "",
             "Shares are relative to advisories with product status.", "",
             "| Feature | All years | 2023-2026 |", "|---|---|---|"]
    recent = [r for r in with_status if r["year"] >= "2023"]
    labels = {"ranges": "Version ranges in product tree", "mixed_status": "Two or more status groups",
              "not_affected": "known_not_affected statements", "investigating": "under_investigation statements",
              "fixed_listed": "fixed statements", "interim": "Mitigation or workaround offered (category as coded)",
              "fix": "Vendor fix offered (category as coded)", "no_fix": "Affected product without vendor fix (category as coded)",
              "interim_only": "Affected product without installable fix, but with another remediation", "flags": "VEX flags present",
              "no_update_fix": "Affected product without installable fix (text heuristic)",
              "multi_product": "Two or more products"}
    for k in FEATURES:
        lines.append(f"| {labels[k]} | {share(with_status, k):.1f}% | {share(recent, k):.1f}% |")
    for label, sub in (("All years", with_status), ("2023-2026", recent)):
        aff = sum(r["affected_products"] for r in sub)
        nofix = sum(r["affected_no_update_fix"] for r in sub)
        lines.append(f"\nProduct level ({label}): {nofix} of {aff} affected product entries "
                     f"({100.0 * nofix / aff:.1f}%) have no installable fix (text heuristic).")
    lines += ["", f"Advisories 2023-2026: {len(recent)}", "",
              "## By publisher (top 10, all years)", "", "| Publisher | Advisories |", "|---|---|"]
    for name, n in Counter(r["publisher"] for r in with_status).most_common(10):
        lines.append(f"| {name} | {n} |")
    by_year = defaultdict(list)
    for r in with_status:
        by_year[r["year"]].append(r)
    lines += ["", "## By year", "", "| Year | n | Interim offered | No fix for some product | Mixed status |",
              "|---|---|---|---|---|"]
    for y in sorted(by_year):
        sub = by_year[y]
        lines.append(f"| {y} | {len(sub)} | {share(sub, 'interim'):.0f}% | {share(sub, 'no_fix'):.0f}% | "
                     f"{share(sub, 'mixed_status'):.0f}% |")
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
