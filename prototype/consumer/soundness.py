"""Independent claim checks on rendered documents (no import of the ``cei`` package).

Two checks are offered:

* ``fidelity`` (current G3, open world): a statement may cover only
  configurations for which the manufacturer's assessed case supports exactly
  the stated label and no other label. Omitted qualifiers range over every value of their
  dimension, including values that are not listed in the case. Witnesses are
  one per listed value plus one abstract witness per membership pattern of
  the version-range predicates, and one other value per open attribute.
  Unsupported witnesses are classified as understated (assessed with higher
  caution), overstated (lower caution), relabelled (different label of equal
  caution) or unassessed.
* ``check`` (earlier closed-world G3): caution-rank comparison over the
  listed configurations only. Kept to report how the earlier semantics differs.

The support is rebuilt here from the raw case JSON (the assessed statements at
their most specific level and the assessed configurations), deliberately
without reusing the producer's code.
"""
from __future__ import annotations

from itertools import product as _product
from operator import eq, ge, gt, le, lt, ne

from .decide import _range_contains, _vkey

CAUTION = {"affected": 2, "under_investigation": 1, "not_assessed": 1, "not_affected": 0, "fixed": 0}
ANY = "<any other value>"
_BUNDLES = ("notice", "finding", "remediation_record")


# ------------------------------------------------------------ closed world (old)

def _covers(stmt, cfg) -> bool:
    if stmt.family != cfg["family"]:
        return False
    if stmt.version is not None and stmt.version != cfg["version"]:
        return False
    if stmt.version_range is not None and not _range_contains(stmt.version_range, cfg["version"]):
        return False
    return all(cfg.get("attrs", {}).get(k) == v for k, v in stmt.conditions.items())


def check(reading, configurations: list, assessment: dict) -> dict:
    unsafe, imprecise = [], []
    for stmt in reading.statements:
        for cfg in configurations:
            if not _covers(stmt, cfg):
                continue
            stated, assessed = CAUTION[stmt.status], CAUTION[assessment[cfg["id"]]]
            if stated < assessed:
                unsafe.append(f"{stmt.product}:{stmt.status}>{cfg['id']}:{assessment[cfg['id']]}")
            elif stated > assessed:
                imprecise.append(f"{stmt.product}:{stmt.status}>{cfg['id']}:{assessment[cfg['id']]}")
    return {"unsafe": unsafe, "imprecise": imprecise}


# ------------------------------------------------------------- open world (G3)

def _assessed_statements(raw: dict) -> list:
    """(status, family, version, range, attrs) of every assessed statement in G."""
    merged: dict = {}
    for unit in raw["units"]:
        claim = unit.get("claim")
        if not claim:
            continue
        top = unit["levels"][-1]["value"]
        d = merged.setdefault(claim, {"status": None, "family": None, "version": None,
                                      "range": None, "attrs": {}})
        parts = []
        if unit["type"] == "product_identity":
            parts.append(("identity", top))
        elif unit["type"] == "status":
            parts.append(("status", top))
        elif unit["type"] == "scope_condition":
            parts.append(("attrs", top))
        elif unit["type"] in _BUNDLES:
            for key in ("identity", "status", "attrs"):
                if key in top:
                    parts.append((key, top[key]))
        for key, value in parts:
            if key == "identity":
                d["family"] = value.get("family", d["family"])
                d["version"] = value.get("version", d["version"])
                d["range"] = value.get("range", d["range"])
            elif key == "status":
                d["status"] = value
            else:
                d["attrs"].update(value)
    return [d for d in merged.values() if d["status"] and d["family"]]


def _support(raw: dict) -> list:
    boxes = []
    for st in _assessed_statements(raw):
        # anchored: the statement must cover some configuration assessed with its label
        anchored = any(raw["assessment"][c["id"]] == st["status"]
                       and _box_has({**st, "status": st["status"]}, c["family"], c["version"], c.get("attrs", {}))
                       for c in raw["configurations"])
        if anchored:
            boxes.append(st)
    for cfg in raw["configurations"]:
        status = raw["assessment"][cfg["id"]]
        if status != "not_assessed":
            boxes.append({"status": status, "family": cfg["family"], "version": cfg["version"],
                          "range": None, "attrs": dict(cfg.get("attrs", {}))})
    return boxes


def _box_has(box: dict, family: str, version, attrs: dict) -> bool:
    if box["family"] != family:
        return False
    if box["version"] is not None:
        if version != box["version"]:
            return False
    if box["range"] is not None:
        if isinstance(version, frozenset):
            if box["range"] not in version:
                return False
        elif not _range_contains(box["range"], version):
            return False
    return all(attrs.get(k) == v for k, v in box["attrs"].items())


def _range_cells(ranges):
    """Enumerate possible range truth sets, independently of the producer."""
    ops = {">=": ge, "<=": le, "!=": ne, ">": gt, "<": lt, "=": eq}
    predicates = {}
    endpoints = set()
    for interval in sorted(ranges):
        body = interval.split("/", 1)[1]
        conditions = []
        if body != "*":
            for term in body.split("|"):
                op = next((o for o in ops if term.startswith(o)), "=")
                bound = _vkey(term[len(op):] if term.startswith(op) else term)
                conditions.append((ops[op], bound))
                endpoints.add(bound)
        predicates[interval] = conditions
    positions = {b: 2 * i + 1 for i, b in enumerate(sorted(endpoints))}
    return {frozenset(r for r, conditions in predicates.items()
                      if all(compare(cell, positions[bound])
                             for compare, bound in conditions))
            for cell in range(2 * len(positions) + 1)}


def fidelity(reading, raw: dict) -> dict:
    support = _support(raw)
    declared = raw.get("attributeDomains", {})
    # Statement-level result: a statement is listed under every kind of
    # unsupported coverage it has, and once under "unfaithful".
    out = {"understated": [], "overstated": [], "relabelled": [], "unassessed": [], "unfaithful": []}
    for stmt in reading.statements:
        fam = stmt.family
        versions = {c["version"] for c in raw["configurations"] if c["family"] == fam}
        versions |= {b["version"] for b in support if b["family"] == fam and b["version"]}
        domains: dict = {}
        for c in raw["configurations"]:
            if c["family"] == fam:
                for k, v in c.get("attrs", {}).items():
                    domains.setdefault(k, set()).add(v)
        for b in support:
            if b["family"] == fam:
                for k, v in b["attrs"].items():
                    domains.setdefault(k, set()).add(v)
        for k, v in stmt.conditions.items():
            domains.setdefault(k, set()).add(v)
        for k, spec in declared.get(fam, {}).items():
            domains.setdefault(k, set()).update(spec.get("values", []))
        candidate_range = stmt.version_range
        if stmt.version is not None:
            vlist = [stmt.version] if candidate_range is None or _range_contains(candidate_range, stmt.version) else []
        else:
            ranges = {b["range"] for b in support if b["family"] == fam and b["range"] is not None}
            if candidate_range is not None:
                ranges.add(candidate_range)
            vlist = sorted((v for v in versions if candidate_range is None
                            or _range_contains(candidate_range, v)), key=_vkey)
            vlist += sorted((cell for cell in _range_cells(ranges)
                             if candidate_range is None or candidate_range in cell),
                            key=lambda cell: tuple(sorted(cell)))
        keys = sorted(domains)
        choices = []
        for k in keys:
            if k in stmt.conditions:
                choices.append([stmt.conditions[k]])
            else:
                closed = declared.get(fam, {}).get(k, {}).get("closed", False)
                choices.append(sorted(domains[k]) + ([] if closed else [ANY]))
        flags = set()
        for v in vlist:
            for combo in _product(*choices):
                attrs = dict(zip(keys, combo))
                conflicting = [b["status"] for b in support if b["status"] != stmt.status and _box_has(b, fam, v, attrs)]
                if not conflicting and any(_box_has(b, fam, v, attrs) for b in support if b["status"] == stmt.status):
                    continue
                other = conflicting[0] if conflicting else next((b["status"] for b in support if _box_has(b, fam, v, attrs)), "not_assessed")
                if other == "not_assessed":
                    flags.add("unassessed")
                elif CAUTION[stmt.status] < CAUTION[other]:
                    flags.add("understated")
                elif CAUTION[stmt.status] > CAUTION[other]:
                    flags.add("overstated")
                else:
                    flags.add("relabelled")
        for flag in flags:
            out[flag].append(f"{stmt.product}:{stmt.status}")
        if flags:
            out["unfaithful"].append(f"{stmt.product}:{stmt.status}")
    return out
