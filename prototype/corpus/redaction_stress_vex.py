"""Redaction stress test on public software-supply-chain CSAF VEX (Chapter 5, E4b).

Same question and classification as redaction_stress.py (E4), applied to the
per-CVE CSAF VEX documents of software distributors (Red Hat, SUSE). These
documents describe *components inside products*: every product status entry
names a component (source RPM, container image, library, ...) as a component
of a product stream, usually with the component version.

A statement is (component, product line, product stream, component version,
status); the product line is the product of the stream's CPE (all RHEL
variants such as EUS or E4S count as one line). The redactions mirror E4:

  R1  drop all version qualifiers    "openssh 8.7p1-38.el9_4.4 in RHEL 9.4 EUS is fixed"
                                      -> "openssh in RHEL is fixed"
  R2  drop the product line           -> "openssh is fixed" (component-wide)
  R3  drop everything below vendor    -> "all components of the vendor are fixed"

A widened statement is classified against the other statements of the same
CVE document (understated, overstated, relabelled, unlisted) exactly as in
redaction_stress.py. Binary RPMs are attributed to their source package
(SUSE: purl qualifier "upstream"; Red Hat: the source RPM with the same
stream and version-release, and for unversioned binary names the mapping
learned from versioned ones); per-architecture duplicates of RPMs and
container images are merged. Every component version therefore counts once
per stream; binary names that cannot be attributed stay separate components.

Usage: python -I redaction_stress_vex.py <redhat|suse> <archive (.tar.zst|.tar.bz2)> <out_dir> [<from_year>]
"""
from __future__ import annotations

import csv
import io
import json
import random
import re
import sys
import tarfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote

STATUS = {"known_affected": "affected", "first_affected": "affected", "last_affected": "affected",
          "known_not_affected": "not_affected", "fixed": "fixed", "first_fixed": "fixed",
          "under_investigation": "under_investigation"}
RANK = {"affected": 2, "under_investigation": 1, "not_affected": 0, "fixed": 0}
CVE_FILE = re.compile(r"cve-(\d{4})-\d+\.json$", re.I)
NEVRA = re.compile(r"^(?P<name>.+)-(?:(?P<epoch>\d+):)?(?P<ver>[^-]+)-(?P<rel>[^-]+)\.(?P<arch>[A-Za-z0-9_]+)$")
SUSE_PKG = re.compile(r"^(?P<name>.+?)-(?P<ver>\d[^-]*)-(?P<rel>[^-]*\d[^-]*\.[^-]*)$")

def parse_purl(p: str):
    """-> (type, name, version or None, qualifiers dict)."""
    p = p[4:] if p.startswith("pkg:") else p
    p, _, quals = p.partition("?")
    quals = dict(q.split("=", 1) for q in quals.split("&") if "=" in q)
    typ, _, rest = p.partition("/")
    rest, _, version = rest.partition("@")
    name = unquote(rest.split("/")[-1])
    return typ, name, (unquote(version) or None), quals


def component_index(doc: dict) -> dict:
    """product_id of a leaf branch -> (purl or None, cpe or None)."""
    out = {}

    def walk(nodes):
        for b in nodes or []:
            if "product" in b:
                pid = b["product"].get("product_id")
                helper = b["product"].get("product_identification_helper") or {}
                out[pid] = (helper.get("purl"), helper.get("cpe"))
            walk(b.get("branches"))
    walk((doc.get("product_tree") or {}).get("branches"))
    return out


def component_of(ref: str, purl: str | None, vendor: str):
    """-> (kind, name, version or None, arch or None, source name or None)."""
    if purl:
        typ, name, version, quals = parse_purl(purl)
        if typ == "rpm":
            if version and not version[0].isdigit():
                name, version = ref, None        # malformed purl of an unversioned entry (SUSE)
            up = quals.get("upstream")
            src = None
            if up:                               # SUSE: the binary package names its source package
                m = NEVRA.match(unquote(up).removesuffix(".rpm"))
                src = m["name"] if m else None
            return "rpm", name, version, quals.get("arch"), src
        if typ == "oci":
            return "oci", name, quals.get("tag") or version, None, None
        return typ, name, version, None, None
    m = NEVRA.match(ref)
    if m:
        return "rpm", m["name"], f'{m["ver"]}-{m["rel"]}', m["arch"], None
    if vendor == "suse":
        m = SUSE_PKG.match(ref)
        if m:
            return "rpm", m["name"], f'{m["ver"]}-{m["rel"]}', None, None
    return "other", ref, None, None, None


def product_line(stream: str, cpe: str | None):
    """-> (product line, stream carries a version)."""
    if not cpe:
        return stream, False
    parts = cpe.split(":")
    if cpe.startswith("cpe:2.3:"):
        product, version = parts[4], parts[5]
    else:
        product = parts[3] if len(parts) > 3 else stream
        version = parts[4] if len(parts) > 4 else ""
    if product.startswith(("rhel", "enterprise_linux")):
        product = "enterprise_linux"            # Red Hat: EUS, E4S, AUS, ELS ... are RHEL
    product = re.sub(r"[-_](ltss|espos|teradata)$", "", product.replace("_", "-"))   # SUSE support variants
    return product, version not in ("", "*", "-")


def statements_of(doc: dict, vendor: str) -> dict:
    """CVE -> set of (component, product line, stream, version, status, stream versioned)."""
    tree = doc.get("product_tree") or {}
    index = component_index(doc)
    purls = {k: v[0] for k, v in index.items()}
    rel = {}
    for r in tree.get("relationships") or []:
        fpn = r.get("full_product_name") or {}
        rel[fpn.get("product_id")] = (r.get("product_reference"), r.get("relates_to_product_reference"))
    # binary RPMs are attributed to their source package: SUSE names it in the
    # purl; for Red Hat, a binary shares stream and version-release with its
    # source RPM, and unversioned binary names inherit the mapping learned there
    entries = {}
    src_by_stream_version = {}
    for pid, (ref, stream) in rel.items():
        c = component_of(ref, purls.get(ref), vendor)
        entries[pid] = (c, stream)
        if c[0] == "rpm" and c[3] == "src" and c[2]:
            src_by_stream_version[(stream, c[2])] = c[1]
    source_of = {}
    for c, stream in entries.values():
        if c[0] != "rpm":
            continue
        src = c[4] or (src_by_stream_version.get((stream, c[2])) if c[3] and c[3] != "src" else None)
        if src:
            source_of[c[1]] = src
    out = {}
    for v in doc.get("vulnerabilities") or []:
        st = set()
        for group, ids in (v.get("product_status") or {}).items():
            if group not in STATUS:
                continue
            for pid in ids or []:
                if pid in entries:
                    c, stream = entries[pid]
                    name = source_of.get(c[1], c[1]) if c[0] == "rpm" else c[1]
                    comp = (name, c[2])
                else:                            # a product itself carries the status
                    comp, stream = (pid, None), pid
                line, versioned = product_line(stream, (index.get(stream) or (None, None))[1])
                st.add((comp[0], line, stream, comp[1], STATUS[group], versioned))
        if st:
            out[v.get("cve") or ""] = st
    return out


KEYS = {"R1": lambda s: (s[0], s[1]),   # component in product line, versions dropped
        "R2": lambda s: (s[0],),        # component-wide
        "R3": lambda s: ()}             # vendor-wide
ST = 4                                  # index of the status in a statement


def classify(stmts: list, rule: str) -> list:
    key = KEYS[rule]
    groups = defaultdict(Counter)
    for s in stmts:
        groups[key(s)][s[ST]] += 1
    out = []
    for s in stmts:
        c = groups[key(s)].copy()
        c[s[ST]] -= 1
        flags = set()
        for st, n in c.items():
            if n <= 0:
                continue
            if RANK[st] > RANK[s[ST]]:
                flags.add("understated")
            elif RANK[st] < RANK[s[ST]]:
                flags.add("overstated")
            elif st != s[ST]:
                flags.add("relabelled")
        # R1 speaks about unlisted versions iff a component or stream version was dropped
        if rule != "R1" or s[3] is not None or s[5]:
            flags.add("unlisted")
        out.append(flags)
    return out


def sibling(stmts: list, s: tuple, rule: str, want: str) -> str:
    key = KEYS[rule]
    for o in stmts:
        if o is s or key(o) != key(s):
            continue
        if (want == "understated" and RANK[o[ST]] > RANK[s[ST]]) or (want == "overstated" and RANK[o[ST]] < RANK[s[ST]]):
            return f"{o[0]} {o[3] or '(no version)'} in {o[2]}: {o[ST]}"
    return ""


def documents(archive: Path):
    if archive.suffix == ".zst":
        import zstandard
        fh = zstandard.ZstdDecompressor().stream_reader(archive.open("rb"))
        tf = tarfile.open(fileobj=fh, mode="r|")
    else:
        tf = tarfile.open(archive, mode="r|*")
    for m in tf:
        if m.isfile() and CVE_FILE.search(m.name):
            yield m.name, tf.extractfile(m).read()


def main() -> None:
    vendor, archive, out_dir = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    from_year = int(sys.argv[4]) if len(sys.argv) > 4 else 2023
    out_dir.mkdir(parents=True, exist_ok=True)
    n_docs = n_stmt = n_versioned = 0
    by_status = Counter()
    seen = set()
    stat = {r: Counter() for r in KEYS}
    docs_flags = {r: Counter() for r in KEYS}
    neg_fixed_under_docs = {r: 0 for r in KEYS}
    under_by_status = {r: Counter() for r in KEYS}
    under_by_component = {r: Counter() for r in KEYS}
    group_sizes = Counter()
    rnd = random.Random(20261120)
    pools = {"conflict": [], "no_conflict": []}
    seen_pool = Counter()
    for name, raw in documents(archive):
        year = int(CVE_FILE.search(name).group(1))
        if year < from_year:
            continue
        cve_key = CVE_FILE.search(name).group(0).lower()
        if cve_key in seen:                      # one document per CVE
            continue
        seen.add(cve_key)
        try:
            doc = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if (doc.get("document") or {}).get("csaf_version") != "2.0":
            continue
        per_cve = statements_of(doc, vendor)
        if not per_cve:
            continue
        n_docs += 1
        doc_flags = {r: set() for r in KEYS}
        doc_negfix_under = {r: False for r in KEYS}
        for cve, st in per_cve.items():
            stmts = sorted(st, key=lambda s: (s[0], s[1], s[2] or "", s[3] or "", s[ST]))
            n_stmt += len(stmts)
            n_versioned += sum(1 for s in stmts if s[3] is not None)
            by_status.update(s[ST] for s in stmts)
            group_sizes.update(Counter(Counter((s[0], s[1]) for s in stmts).values()))
            per_rule = {r: classify(stmts, r) for r in KEYS}
            for i, s in enumerate(stmts):
                for r in KEYS:
                    fl = per_rule[r][i]
                    for f in fl:
                        stat[r][f] += 1
                    if fl:
                        stat[r]["unfaithful"] += 1
                        if "understated" not in fl:
                            stat[r]["accepted_by_closed_world"] += 1
                    if "understated" in fl:
                        under_by_status[r][s[ST]] += 1
                        if s[ST] in ("fixed", "not_affected"):
                            under_by_component[r][s[0]] += 1
                            doc_negfix_under[r] = True
                    doc_flags[r] |= fl
                fl = per_rule["R1"][i]
                if fl:
                    pool = "conflict" if fl & {"understated", "overstated"} else "no_conflict"
                    seen_pool[pool] += 1
                    row = {"document": name.split("/")[-1], "cve": cve, "component": s[0], "product_line": s[1],
                           "stream": s[2] or "", "version": s[3] or "", "status": s[ST], "R1_flags": "+".join(sorted(fl)),
                           "R2_flags": "+".join(sorted(per_rule["R2"][i])),
                           "evidence": sibling(stmts, s, "R1", "understated" if "understated" in fl else "overstated")
                           if pool == "conflict" else ""}
                    k = len(pools[pool])
                    if k < 10:
                        pools[pool].append(row)
                    else:
                        j = rnd.randrange(seen_pool[pool])
                        if j < 10:
                            pools[pool][j] = row
        for r in KEYS:
            for f in doc_flags[r]:
                docs_flags[r][f] += 1
            if doc_flags[r]:
                docs_flags[r]["unfaithful"] += 1
            if doc_negfix_under[r]:
                docs_flags[r]["negative_or_fixed_understated"] += 1
    sizes = sorted(group_sizes.elements())
    summary = {"vendor": vendor, "archive": archive.name, "from_cve_year": from_year,
               "documents": n_docs, "statements": n_stmt, "statements_by_status": dict(by_status),
               "statements_with_component_version": n_versioned,
               "statements_per_component_product_line_and_cve": {
                   "groups": len(sizes), "median": sizes[len(sizes) // 2], "p99": sizes[int(0.99 * len(sizes))],
                   "max": sizes[-1], "share_at_most_20": round(sum(x <= 20 for x in sizes) / len(sizes), 5)},
               "rules": {}}
    for r in KEYS:
        summary["rules"][r] = {
            "statements_unfaithful": stat[r]["unfaithful"],
            "statements_understated": stat[r]["understated"],
            "statements_overstated": stat[r]["overstated"],
            "statements_relabelled": stat[r]["relabelled"],
            "statements_unlisted": stat[r]["unlisted"],
            "statements_unfaithful_but_accepted_by_closed_world_check": stat[r]["accepted_by_closed_world"],
            "documents_unfaithful": docs_flags[r]["unfaithful"],
            "documents_understated": docs_flags[r]["understated"],
            "documents_overstated": docs_flags[r]["overstated"],
            "documents_unlisted": docs_flags[r]["unlisted"],
            "documents_negative_or_fixed_understated": docs_flags[r]["negative_or_fixed_understated"],
            "understated_by_status": dict(under_by_status[r]),
            "negative_or_fixed_understated_top_components": dict(under_by_component[r].most_common(10)),
        }
    sample = pools["conflict"] + pools["no_conflict"]
    with (out_dir / "manual_check_sample.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(sample[0]) + ["manual_check"])
        w.writeheader()
        for x in sample:
            w.writerow({**x, "manual_check": ""})
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
