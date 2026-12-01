"""Count ICS advisories with conflicting labels before and after omitting a version.

Input is the CISA GitHub ZIP at the pinned E4 commit. The comparison follows
the original product-tree extraction and compares distinct product identifiers
within the same vulnerability in a single advisory.
"""
import argparse
import json
from collections import defaultdict
from pathlib import Path
from zipfile import ZipFile

from redaction_stress import STATUS, products

COMMIT = "ab2ab50259b85f11172cef0f3af631538f6fa3dc"


def compare(doc):
    product_map = products(doc)
    has_status = False
    before = after = False
    for vulnerability in doc.get("vulnerabilities") or []:
        by_product = defaultdict(lambda: ([], []))
        for label, ids in vulnerability.get("product_status", {}).items():
            if label not in STATUS:
                continue
            for pid in ids:
                if pid in product_map:
                    has_status = True
                    vendor, family, product, version = product_map[pid]
                    entries = by_product[vendor, family, product]
                    side = 0 if STATUS[label] in {"fixed", "not_affected"} else 1
                    entries[side].append((pid, version))
        for reassuring, cautious in by_product.values():
            for left, qualifier in reassuring:
                for right, other in cautious:
                    if left != right:
                        after = True
                        before |= qualifier == other
    return has_status, before, after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    considered = before = after = 0
    prefix = f"CSAF-{COMMIT}/csaf_files/OT/white/"
    with ZipFile(args.archive) as archive:
        for path in archive.namelist():
            if not path.startswith(prefix) or not path.endswith(".json"):
                continue
            doc = json.loads(archive.read(path))
            metadata = doc.get("document", {})
            if metadata.get("csaf_version") != "2.0" or metadata["tracking"]["initial_release_date"][:4] < "2023":
                continue
            used, raw_match, omitted_match = compare(doc)
            considered += used
            before += raw_match
            after += omitted_match
    if (considered, after) != (1753, 99):
        raise ValueError(f"Document counts differ from the pinned study: {considered}, {after}")
    result = {"commit": COMMIT, "advisories": considered, "original": before, "omit_version": after}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(result)


if __name__ == "__main__":
    main()
