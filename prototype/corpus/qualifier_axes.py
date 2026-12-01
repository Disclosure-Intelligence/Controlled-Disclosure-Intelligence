#!/usr/bin/env python3
"""Separate two version omissions on the ten archived J2C source/sibling pairs.

Each pair was selected for a conflict between product releases. The unit of
analysis is that pair, not a full document or random sample. Keep a component
version unknown when a sibling's version is absent: the data cannot establish
whether the same version is present in both releases.
"""
import argparse
import csv
import json
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "evaluation/llm_judges/j2c_software_statements.json"


def compare(pair):
    source_release, sibling_release = pair["stream"], pair["sibling_stream"]
    if source_release == sibling_release or pair["sibling_status"] != "affected":
        raise ValueError(f"Unexpected J2C pair: {pair['cve']}")
    source_version, sibling_version = pair["version"], pair["sibling_version"]
    if source_version == sibling_version:
        release_only = "same literal component qualifier"
    elif source_version is None or sibling_version is None:
        release_only = "component version correspondence unknown"
    else:
        release_only = "different literal component versions"
    return {"vendor": pair["vendor"], "cve": pair["cve"], "component": pair["component"],
            "original_status": pair["status"], "component_version": source_version,
            "source_release": source_release, "sibling_release": sibling_release,
            "sibling_component_version": sibling_version,
            "drop_component_version_only": "product releases still distinguish these entries",
            "drop_product_release_only": release_only,
            "drop_both": "same component and product line; conflicting labels"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    rows = [compare(pair) for pair in json.loads(SOURCE.read_text(encoding="utf-8"))]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    n_same = sum(r["drop_product_release_only"] == "same literal component qualifier" for r in rows)
    print(f"Archived cross-release pairs: {len(rows)}. "
          f"{n_same} expose a conflicting sibling when only the product release is dropped "
          f"with the component qualifier held fixed.")


if __name__ == "__main__":
    main()
