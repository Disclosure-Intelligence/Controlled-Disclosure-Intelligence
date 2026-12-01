"""Claim scope semantics and G3 scope fidelity under an open configuration world.

A claim scope is a *box* over the attribute space of one product family: a
family, optionally an exact version or a ``vers:generic/...`` range, and
optionally attribute constraints (configuration conditions). An omitted
qualifier is unconstrained: the claim then speaks about every value of that
dimension, including values that are not listed anywhere in the case (open
world). Configurations in the case are therefore *not* the universe of
quantification; they are only witnesses.

Scope fidelity (G3, Eq. cei-fidelity): a released claim with label ``s`` is
faithful iff every configuration it covers is supported for exactly ``s`` by
the manufacturer's assessed case G, i.e. lies in Support(s) and in no Support(s')
for another label s' (exact label: no understatement, overstatement or
relabelling, and no configuration that G labels inconsistently), where

    Support(s) = U { scope of a G-claim with status s at its most specific level }
               U { assessed configuration omega with sigma(omega) = s }.

The check enumerates listed values and abstract witnesses for unlisted values.
For versions, the abstract witnesses distinguish all membership patterns of
range predicates in the candidate and the supports. Equality constraints
are exact; the range partition may include unrealizable cells, which can
cause rejection but cannot hide a conflicting or missing support.

The caution order RANK is retained only to *classify* infidelities for the
evaluation (understatement, overstatement, unassessed coverage); it is no
longer the acceptance criterion.
"""
from __future__ import annotations

import itertools

RANK = {"affected": 2, "under_investigation": 1, "not_assessed": 1,
        "not_affected": 0, "fixed": 0}
OTHER = "⊥"           # any value not listed in the case


def version_key(v: str) -> tuple:
    return tuple(int(p) if p.isdigit() else p for p in v.split("."))


def _comparators(vers: str) -> list:
    if not vers.startswith("vers:"):
        raise ValueError(f"not a vers range: {vers}")
    spec = vers.split("/", 1)[1]
    if spec == "*":
        return []
    terms = []
    for part in spec.split("|"):
        for op in (">=", "<=", "!=", ">", "<", "="):
            if part.startswith(op):
                terms.append((op, version_key(part[len(op):])))
                break
        else:
            terms.append(("=", version_key(part)))
    return terms


def _accepts(op: str, value, bound) -> bool:
    if op == ">=":
        return value >= bound
    if op == "<=":
        return value <= bound
    if op == ">":
        return value > bound
    if op == "<":
        return value < bound
    if op == "!=":
        return value != bound
    return value == bound


def in_range(version: str, vers: str) -> bool:
    """Evaluate a vers:generic range made of '|'-separated comparators."""
    value = version_key(version)
    return all(_accepts(op, value, bound) for op, bound in _comparators(vers))


def version_memberships(ranges: set) -> dict:
    """Range truths of unlisted versions, including intersections of ranges.

    Each bound and the open intervals between successive bounds form cells
    on which all comparisons have constant truth. An empty interval can add
    an extra test context, which only makes G2 more conservative.
    """
    terms = {r: _comparators(r) for r in sorted(ranges)}
    bounds = sorted({bound for pairs in terms.values() for _, bound in pairs})
    positions = {bound: 2 * i + 1 for i, bound in enumerate(bounds)}
    representatives = {}
    for cell in range(2 * len(bounds) + 1):
        true_ranges = tuple(r for r, pairs in terms.items()
                            if all(_accepts(op, cell, positions[b]) for op, b in pairs))
        if true_ranges in representatives.values():
            continue
        if not true_ranges:
            label = OTHER
        elif len(true_ranges) == 1:
            label = f"{OTHER}in:{true_ranges[0]}"
        else:
            label = f"{OTHER}cell:{cell}"
        representatives[label] = true_ranges
    return representatives


def covers(scope: dict, config: dict) -> bool:
    """Does a scope box contain a concrete (listed) configuration?"""
    if scope.get("family") != config["family"]:
        return False
    if "version" in scope and scope["version"] != config["version"]:
        return False
    if "range" in scope and not in_range(config["version"], scope["range"]):
        return False
    attrs = config.get("attrs", {})
    return all(attrs.get(k) == v for k, v in scope.get("attrs", {}).items())


# ------------------------------------------------------------ support model

def _box(scope: dict) -> dict:
    out = {"family": scope.get("family"), "attrs": dict(scope.get("attrs", {}))}
    if "version" in scope:
        out["version"] = scope["version"]
    if "range" in scope:
        out["range"] = scope["range"]
    return out


def supports(case) -> dict:
    """Support(s) per status label: G-claim boxes and assessed configuration points.

    Computed from the complete assessed case G (all units at their most
    specific level). A G claim supports its label only if it is anchored in
    at least one listed configuration assessed with that label; a statement
    about products the case never assessed supports nothing. Unassessed
    configurations support no label.
    """
    from .content import collect  # local import avoids a cycle
    full = {u: len(x.levels) for u, x in case.units.items()}
    out: dict = {}
    for cc in collect(case, full).claims:
        if cc.status is None or not cc.identity:
            continue
        box = _box({**cc.identity, "attrs": dict(cc.attrs)})
        if any(covers(box, cfg) and case.assessment[cfg["id"]] == cc.status for cfg in case.configurations):
            out.setdefault(cc.status, []).append(box)
    for cfg in case.configurations:
        status = case.assessment[cfg["id"]]
        if status == "not_assessed":
            continue
        point = {"family": cfg["family"], "version": cfg["version"], "attrs": dict(cfg.get("attrs", {}))}
        out.setdefault(status, []).append(point)
    return out


def _domains(case, family: str, scope: dict, boxes: list) -> tuple:
    """Listed versions and attribute values of a family, plus closedness."""
    versions, values = set(), {}
    declared = (getattr(case, "attribute_domains", None) or {}).get(family, {})
    for cfg in case.configurations:
        if cfg["family"] == family:
            versions.add(cfg["version"])
            for a, v in cfg.get("attrs", {}).items():
                values.setdefault(a, set()).add(v)
    for b in boxes + [scope]:
        if b.get("family") != family:
            continue
        if "version" in b:
            versions.add(b["version"])
        for a, v in b.get("attrs", {}).items():
            values.setdefault(a, set()).add(v)
    closed = {}
    for a, spec in declared.items():
        values.setdefault(a, set()).update(spec.get("values", []))
        closed[a] = bool(spec.get("closed", False))
    return versions, values, closed


def witnesses(case, scope: dict, boxes: list) -> list:
    """One witness configuration per equivalence class covered by ``scope``."""
    family = scope.get("family")
    versions, values, closed = _domains(case, family, scope, boxes)
    candidate_range = scope.get("range")
    if "version" in scope:
        version = scope["version"]
        vs = [version] if candidate_range is None or in_range(version, candidate_range) else []
    else:
        ranges = {b["range"] for b in boxes + [scope]
                  if b.get("family") == family and "range" in b}
        vs = sorted((v for v in versions
                     if candidate_range is None or in_range(v, candidate_range)), key=version_key)
        vs.extend((OTHER, memberships)
                  for memberships in version_memberships(ranges).values()
                  if candidate_range is None or candidate_range in memberships)
    dims = []
    names = sorted(values)
    for a in names:
        if a in scope.get("attrs", {}):
            dims.append([scope["attrs"][a]])
        else:
            dims.append(sorted(values[a]) + ([] if closed.get(a) else [OTHER]))
    out = []
    for v in vs:
        for combo in itertools.product(*dims) if dims else [()]:
            out.append({"family": family, "version": v, "attrs": dict(zip(names, combo))})
    return out


def _in_box(box: dict, point: dict) -> bool:
    if box.get("family") != point["family"]:
        return False
    v = point["version"]
    if "version" in box:
        if isinstance(v, tuple) or v != box["version"]:
            return False
    if "range" in box:
        if isinstance(v, tuple):
            if box["range"] not in v[1]:
                return False
        elif not in_range(v, box["range"]):
            return False
    return all(point["attrs"].get(a, OTHER) == val for a, val in box.get("attrs", {}).items())


def _assessed_status(case, point: dict) -> str:
    """Status the case assigns to a witness that is a listed configuration."""
    if isinstance(point["version"], tuple):
        return "not_assessed"
    for cfg in case.configurations:
        if (cfg["family"] == point["family"] and cfg["version"] == point["version"]
                and all(cfg.get("attrs", {}).get(a, OTHER) == v for a, v in point["attrs"].items())):
            return case.assessment[cfg["id"]]
    return "not_assessed"


def fidelity(case, status: str, scope: dict, support: dict | None = None) -> dict:
    """G3 scope fidelity of one claim; see module docstring.

    Returns ``unsupported`` witnesses (empty iff faithful) classified as
    ``understated`` (assessed with higher caution), ``overstated`` (assessed
    with lower caution), ``relabelled`` (a different label of equal caution,
    e.g. fixed vs. not_affected) or ``unassessed``.
    """
    support = supports(case) if support is None else support
    all_boxes = [b for bs in support.values() for b in bs]
    same = support.get(status, [])
    out = {"witnesses": 0, "unsupported": [], "understated": [], "overstated": [],
           "relabelled": [], "unassessed": []}
    for w in witnesses(case, scope, all_boxes):
        out["witnesses"] += 1
        others = [s for s, bs in support.items() if s != status and any(_in_box(b, w) for b in bs)]
        if any(_in_box(b, w) for b in same) and not others:
            continue
        label = others[0] if others else next((s for s, bs in support.items() if any(_in_box(b, w) for b in bs)), None)
        label = label or _assessed_status(case, w)
        tag = _fmt(w)
        out["unsupported"].append(tag)
        if label == "not_assessed":
            out["unassessed"].append(tag)
        elif RANK[status] < RANK[label]:
            out["understated"].append(tag)
        elif RANK[status] > RANK[label]:
            out["overstated"].append(tag)
        else:
            out["relabelled"].append(tag)
    return out


def _fmt(w: dict) -> str:
    v = w["version"]
    if isinstance(v, tuple):
        v = OTHER + (" [" + ", ".join(v[1]) + "]" if v[1] else "")
    attrs = ",".join(f"{a}={x}" for a, x in sorted(w["attrs"].items()))
    return f"{w['family']} {v}" + (f" [{attrs}]" if attrs else "")


def judge_claim(status: str, scope: dict, configurations: list, assessment: dict) -> dict:
    """Legacy finite-universe comparison by caution rank (kept for the ablation
    that reproduces the earlier, closed-world G3 and for reporting)."""
    covered = [c["id"] for c in configurations if covers(scope, c)]
    unsafe = [cid for cid in covered if RANK[status] < RANK[assessment[cid]]]
    imprecise = [cid for cid in covered if RANK[status] > RANK[assessment[cid]]]
    return {"covered": covered, "unsafe": unsafe, "imprecise": imprecise}
