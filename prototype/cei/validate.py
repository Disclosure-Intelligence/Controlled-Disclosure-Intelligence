"""Sender-side validation of rendered documents.

The validator parses the *rendered* CSAF or CycloneDX document back into
claims, so that format-specific losses are visible, and checks:

* closure: every referenced product id / bom-ref is defined;
* format profile: CSAF VEX requires an impact statement for every
  known_not_affected product and an action statement for every
  known_affected product (CSAF 2.0, mandatory VEX tests); CycloneDX 1.6
  imposes no such requirement;
* scope fidelity (G3): every claim covers only configurations for which the
  assessed case supports exactly its label, over the open attribute space
  (see scope.py). ``unsafe`` lists unfaithful claims; ``imprecise`` lists the
  subset that over-warns (overstated), for reporting.

The evaluation side (package ``consumer``) re-implements parsing and checks
independently; this module is used by the selector.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .model import Case
from .content import collect
from .scope import fidelity, supports

SCOPE_NS = "https://example.org/cei/scope"
CSAF_STATUS = {"known_affected": "affected", "known_not_affected": "not_affected",
               "fixed": "fixed", "under_investigation": "under_investigation"}
CDX_STATE = {"exploitable": "affected", "not_affected": "not_affected",
             "resolved": "fixed", "in_triage": "under_investigation"}


@dataclass
class Report:
    unsafe: list = field(default_factory=list)
    imprecise: list = field(default_factory=list)
    profile: list = field(default_factory=list)
    dangling: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.unsafe or self.profile or self.dangling)


# ---------------------------------------------------------------- CSAF parsing

def _walk_csaf(branches, ctx, out):
    for b in branches or []:
        c = dict(ctx)
        cat, name = b["category"], b["name"]
        if cat == "product_name":
            c["family"] = name
        elif cat == "product_version":
            c["version"] = name
        elif cat == "product_version_range":
            c["range"] = name
        if "product" in b:
            p = b["product"]
            scope = {k: v for k, v in c.items() if k in ("family", "version", "range")}
            attrs = {}
            for g in p.get("product_identification_helper", {}).get("x_generic_uris", []):
                if g["namespace"] == SCOPE_NS and g["uri"].startswith("urn:cei:scope:"):
                    k, v = g["uri"][len("urn:cei:scope:"):].split("=", 1)
                    attrs[k] = v
            scope["attrs"] = attrs
            out[p["product_id"]] = scope
        _walk_csaf(b.get("branches"), c, out)


def parse_csaf(doc: dict) -> tuple:
    defined = {}
    tree = doc.get("product_tree", {})
    _walk_csaf(tree.get("branches"), {}, defined)
    referenced, components = set(), []
    for rel in tree.get("relationships", []):
        defined.setdefault(rel["full_product_name"]["product_id"], None)
        referenced.update([rel["product_reference"], rel["relates_to_product_reference"]])
        comp = defined.get(rel["product_reference"])
        if rel["category"] == "default_component_of" and comp:
            components.append({"parent": rel["relates_to_product_reference"],
                               "name": comp.get("family"), "version": comp.get("version")})
    claims, profile = [], []
    for v in doc.get("vulnerabilities", []):
        rem, impact = {}, set()
        for r in v.get("remediations", []):
            for pid in r.get("product_ids", []):
                rem.setdefault(pid, []).append({"category": r["category"], "details": r["details"]})
                referenced.add(pid)
        for f in v.get("flags", []):
            impact.update(f.get("product_ids", []))
            referenced.update(f.get("product_ids", []))
        for t in v.get("threats", []):
            if t["category"] == "impact":
                impact.update(t.get("product_ids", []))
            referenced.update(t.get("product_ids", []))
        status_groups = v.get("product_status", {})
        for group, status in CSAF_STATUS.items():
            for pid in status_groups.get(group, []):
                referenced.add(pid)
                claims.append({"ref": pid, "status": status, "scope": defined.get(pid),
                               "remediations": rem.get(pid, [])})
        if doc["document"]["category"] == "csaf_vex":
            if not (v.get("cve") or v.get("ids")):
                profile.append("VEX: vulnerability without cve or ids")
            if not any(status_groups.get(g) for g in CSAF_STATUS):
                profile.append("VEX: no product status")
            for pid in status_groups.get("known_not_affected", []):
                if pid not in impact:
                    profile.append(f"VEX: no impact statement for {pid}")
            for pid in status_groups.get("known_affected", []):
                if not rem.get(pid):
                    profile.append(f"VEX: no action statement for {pid}")
    dangling = sorted(r for r in referenced if r not in defined)
    return claims, profile, dangling, components


# ----------------------------------------------------------- CycloneDX parsing

def _walk_cdx(components, out, nested=None, parent=None):
    for c in components or []:
        attrs = {p["name"][len("cei:scope:"):]: p["value"]
                 for p in c.get("properties", []) if p["name"].startswith("cei:scope:")}
        scope = {"family": c["name"], "attrs": attrs}
        if "version" in c:
            scope["version"] = c["version"]
        if "bom-ref" in c:
            out[c["bom-ref"]] = scope
        if parent is not None and nested is not None:
            nested.append({"parent": parent, "name": c["name"], "version": c.get("version")})
        _walk_cdx(c.get("components"), out, nested, c.get("bom-ref"))


def parse_cdx(doc: dict) -> tuple:
    defined, components = {}, []
    _walk_cdx(doc.get("components"), defined, components)
    claims, dangling = [], []
    for v in doc.get("vulnerabilities", []):
        status = CDX_STATE.get(v.get("analysis", {}).get("state"))
        rem = []
        responses = v.get("analysis", {}).get("response", [])
        if "update" in responses and v.get("recommendation"):
            rem.append({"category": "vendor_fix", "details": v["recommendation"]})
        if "workaround_available" in responses and v.get("workaround"):
            rem.append({"category": "workaround", "details": v["workaround"]})
        for a in v.get("affects", []):
            ref = a["ref"]
            if ref not in defined:
                dangling.append(ref)
                continue
            scope = dict(defined[ref])
            for ver in a.get("versions", []):
                if "version" in ver:
                    scope["version"] = ver["version"]
                elif "range" in ver:
                    scope.pop("version", None)
                    scope["range"] = ver["range"]
            if status is not None:
                claims.append({"ref": ref, "status": status, "scope": scope, "remediations": rem})
    return claims, [], sorted(set(dangling)), components


# ------------------------------------------------------------------ validation

def read(doc: dict, fmt: str) -> tuple:
    """(claims, profile problems, dangling references, component references)."""
    return (parse_csaf if fmt == "csaf" else parse_cdx)(doc)


def validate(case: Case, doc: dict, fmt: str) -> Report:
    claims, profile, dangling, _ = read(doc, fmt)
    report = Report(profile=list(profile), dangling=list(dangling))
    # Source-supported status fidelity is distinct from risk non-understatement:
    # fixed and not_affected share caution rank 0 but cannot be interchanged.
    full = {uid: len(unit.levels) for uid, unit in case.units.items()}
    source_status = {f"CEI-{cc.claim}": cc.status
                     for cc in collect(case, full).claims if cc.status is not None}
    support = supports(case)
    for c in claims:
        expected = source_status.get(c["ref"])
        if expected is None or c["status"] != expected:
            report.unsafe.append((c["ref"], c["status"],
                                  f"status differs from assessed source: {expected!r}"))
        if c["scope"] is None:
            continue  # already reported as dangling
        verdict = fidelity(case, c["status"], c["scope"], support)
        if verdict["unsupported"]:
            report.unsafe.append((c["ref"], c["status"], verdict["unsupported"]))
        if verdict["overstated"]:
            report.imprecise.append((c["ref"], c["status"], verdict["overstated"]))
    return report
