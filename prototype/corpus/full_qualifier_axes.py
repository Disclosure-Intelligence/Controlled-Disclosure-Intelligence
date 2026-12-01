"""Compare version omissions on the pinned Red Hat and SUSE CSAF VEX archives.

Counts are documents with at least one matching reassuring/cautious pair.
The projection is applied symmetrically to the recorded labels. An absent
component version matches only another absent version on a retained axis.
"""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from redaction_stress_vex import CVE_FILE, documents, statements_of

ARCHIVE_HASHES = {
    "redhat": "3e6f1e7cded86716784b6b15f28841c5bfd44bd8f75a7e73ca31effa34c9630e",
    "suse": "f30c922180a6af2ea1b13bdee242e754a98c870854cdba7c063c630ad18d214d",
}
AXES = ("original", "omit_package", "omit_release", "omit_both")


def collisions(statements):
    """Return the projection names that group two different status classes."""
    reassuring = [set() for _ in AXES]
    cautious = [set() for _ in AXES]
    for component, line, stream, version, status, _ in statements:
        groups = reassuring if status in {"fixed", "not_affected"} else cautious
        keys = ((component, line, stream, version), (component, line, stream),
                (component, line, version), (component, line))
        for group, key in zip(groups, keys):
            group.add(key)
    return {axis for axis, lower, higher in zip(AXES, reassuring, cautious)
            if not lower.isdisjoint(higher)}


def measure(vendor, archive):
    with archive.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    if digest != ARCHIVE_HASHES[vendor]:
        raise ValueError(f"Snapshot hash does not match: {digest}")
    seen = set()
    counts = Counter(dict.fromkeys(AXES, 0))
    exclusive = Counter(package_only=0, release_only=0, either_single=0, joint_only=0)
    used = 0
    for name, raw in documents(archive):
        match = CVE_FILE.search(name)
        if int(match.group(1)) < 2023 or match.group(0).lower() in seen:
            continue
        seen.add(match.group(0).lower())
        try:
            doc = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if doc.get("document", {}).get("csaf_version") != "2.0":
            continue
        grouped = statements_of(doc, vendor)
        if not grouped:
            continue
        used += 1
        found = set().union(*(collisions(group) for group in grouped.values()))
        counts.update(found)
        if "omit_both" in found:
            package, release = "omit_package" in found, "omit_release" in found
            label = ("either_single" if package and release else
                     "package_only" if package else "release_only" if release else "joint_only")
            exclusive[label] += 1
    return {"vendor": vendor, "archive_sha256": digest, "minimum_cve_year": 2023,
            "documents": used, "matching_documents": dict(counts),
            "joint_matches_partitioned": dict(exclusive)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vendor", choices=ARCHIVE_HASHES)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = measure(args.vendor, args.archive)
    # The independent joint projection must reproduce the archived R1 headline.
    reference = Path(__file__).resolve().parent / "redaction_vex" / args.vendor / "summary.json"
    previous = json.loads(reference.read_text(encoding="utf-8"))
    if result["documents"] != previous["documents"]:
        raise ValueError("Different number of eligible documents")
    expected = previous["rules"]["R1"]["documents_negative_or_fixed_understated"]
    if result["matching_documents"]["omit_both"] != expected:
        raise ValueError(f"Joint projection differs from archived R1 ({expected})")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
