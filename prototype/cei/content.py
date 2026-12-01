"""Collect the content a view releases, per claim, before format rendering.

Evidence units are typed. Most types carry one field of a claim (product
identity, status, scope condition, justification, remediation, component
reference). Bundle types carry several fields at once, as a real record does:
a reviewed product *notice*, a *finding*, or a *remediation record*. The
paper's running example uses only single-field units; the bundle types remain
supported for cases that hold records. Released units of one claim are merged.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .model import Case, View

BUNDLE_TYPES = ("notice", "finding", "remediation_record")


@dataclass
class ClaimContent:
    claim: str
    identity: dict | None = None        # {"family", "version"|"range"}
    status: str | None = None
    attrs: dict = field(default_factory=dict)
    justification: dict | None = None    # {"csaf_flag", "cdx_justification", "detail"?}
    remediations: list = field(default_factory=list)  # [{"category", "details"}]
    component: dict | None = None        # {"name", "version"?, "supplier"?}


@dataclass
class ViewContent:
    claims: list
    notes: list  # [{"title", "text"}]
    vulnerability: dict | None = None  # released vulnerability identifier, e.g. {"id": "CVE-..."}


CASE_LEVEL_TYPES = ("vulnerability_id",)


def _merge(cc: ClaimContent, value: dict) -> None:
    if "identity" in value:
        ident = dict(value["identity"])
        if cc.identity is None or len(ident) > len(cc.identity):
            cc.identity = ident
    if "status" in value:
        if cc.status is not None and cc.status != value["status"]:
            raise ValueError(f"claim {cc.claim}: conflicting statuses in released units")
        cc.status = value["status"]
    cc.attrs.update(value.get("attrs", {}))
    if "justification" in value:
        cc.justification = dict(value["justification"])
    for r in value.get("remediations", []):
        if r not in cc.remediations:
            cc.remediations.append(dict(r))
    if "component" in value:
        cc.component = dict(value["component"])


def collect(case: Case, view: View) -> ViewContent:
    claims = []
    for cid in case.claims:
        cc = ClaimContent(cid)
        for unit in case.units_of_claim(cid):
            lvl = unit.level(view.get(unit.id, 0))
            if lvl is None:
                continue
            if unit.type in BUNDLE_TYPES:
                _merge(cc, lvl.value)
            elif unit.type == "product_identity":
                _merge(cc, {"identity": lvl.value})
            elif unit.type == "status":
                _merge(cc, {"status": lvl.value})
            elif unit.type == "scope_condition":
                _merge(cc, {"attrs": lvl.value})
            elif unit.type == "justification":
                _merge(cc, {"justification": lvl.value})
            elif unit.type == "remediation":
                _merge(cc, {"remediations": [lvl.value]})
            elif unit.type == "component_reference":
                _merge(cc, {"component": lvl.value})
            else:
                raise ValueError(f"unit type {unit.type} not supported inside a claim")
        cc.remediations.sort(key=lambda r: (r["category"], r["details"]))
        claims.append(cc)
    notes, vulnerability = [], None
    for unit in case.units.values():
        if unit.claim is None:
            lvl = unit.level(view.get(unit.id, 0))
            if lvl is None:
                continue
            if unit.type == "vulnerability_id":
                vulnerability = dict(lvl.value)
            else:
                notes.append(dict(lvl.value))
    return ViewContent(claims, notes, vulnerability)
