"""Render a view as a CSAF 2.0 document (VEX profile when claims are present)."""
from __future__ import annotations

from .content import collect
from .model import Case, View

DATE = "2026-10-14T00:00:00.000Z"
SCOPE_NS = "https://example.org/cei/scope"
STATUS_GROUP = {"affected": "known_affected", "not_affected": "known_not_affected",
                "fixed": "fixed", "under_investigation": "under_investigation"}


def product_id(claim: str) -> str:
    return f"CEI-{claim}"


def _product(cc) -> dict:
    ident = cc.identity
    label = ident["family"] + (f" {ident['version']}" if "version" in ident else "")
    if "range" in ident:
        label += f" {ident['range']}"
    if cc.attrs:
        # Scope conditions also go into the standard product name, so that a
        # consumer that ignores the CDI metadata below still sees them.
        label += " (only if " + ", ".join(f"{k}={v}" for k, v in sorted(cc.attrs.items())) + ")"
    prod = {"name": label, "product_id": product_id(cc.claim)}
    if cc.attrs:
        prod["product_identification_helper"] = {"x_generic_uris": [
            {"namespace": SCOPE_NS, "uri": f"urn:cei:scope:{k}={v}"} for k, v in sorted(cc.attrs.items())]}
    return prod


def _product_branch(cc) -> dict:
    ident = cc.identity
    if "version" in ident:
        leaf = {"category": "product_version", "name": ident["version"], "product": _product(cc)}
        return {"category": "product_name", "name": ident["family"], "branches": [leaf]}
    if "range" in ident:
        leaf = {"category": "product_version_range", "name": ident["range"], "product": _product(cc)}
        return {"category": "product_name", "name": ident["family"], "branches": [leaf]}
    return {"category": "product_name", "name": ident["family"], "product": _product(cc)}


def _component_branch(cc) -> dict:
    comp = cc.component
    pid = product_id(cc.claim) + "-COMP"
    label = comp["name"] + (f" {comp['version']}" if "version" in comp else "")
    product = {"name": label, "product_id": pid}
    if "version" in comp:
        inner = {"category": "product_name", "name": comp["name"], "branches": [
            {"category": "product_version", "name": comp["version"], "product": product}]}
    else:
        inner = {"category": "product_name", "name": comp["name"], "product": product}
    if "supplier" in comp:
        return {"category": "vendor", "name": comp["supplier"], "branches": [inner]}
    return inner


def render(case: Case, view: View, recipient_id: str, marking: str | None = None) -> dict:
    content = collect(case, view)
    vendor_branches, component_branches, relationships = [], [], []
    product_status, flags, threats, remediations = {}, [], [], []
    for cc in content.claims:
        pid = product_id(cc.claim)
        if cc.identity is not None:
            vendor_branches.append(_product_branch(cc))
        if cc.component is not None:
            component_branches.append(_component_branch(cc))
            relationships.append({
                "category": "default_component_of",
                "full_product_name": {"name": f"{cc.component['name']} in {pid}", "product_id": pid + "-WITH-COMP"},
                "product_reference": pid + "-COMP",
                "relates_to_product_reference": pid})
        if cc.status is None:
            continue
        product_status.setdefault(STATUS_GROUP[cc.status], []).append(pid)
        if cc.justification is not None:
            flags.append({"label": cc.justification["csaf_flag"], "product_ids": [pid]})
            if "detail" in cc.justification:
                threats.append({"category": "impact", "details": cc.justification["detail"], "product_ids": [pid]})
        for r in cc.remediations:
            remediations.append({"category": r["category"], "details": r["details"], "product_ids": [pid]})

    branches = []
    if vendor_branches:
        branches.append({"category": "vendor", "name": case.manufacturer, "branches": vendor_branches})
    branches.extend(component_branches)

    vid = (content.vulnerability or {}).get("id")
    notes = [{"category": "other", "title": n["title"], "text": n["text"]} for n in content.notes]
    has_claims = bool(product_status)
    if not has_claims:
        notes.append({"category": "general", "title": "Applicability",
                      "text": "No assessment in this document applies to your product. Contact the manufacturer."})
    doc = {
        "document": {
            "category": "csaf_vex" if has_claims else "csaf_base",
            "csaf_version": "2.0",
            "lang": "en",
            "publisher": {"category": "vendor", "name": case.manufacturer, "namespace": "https://example.org"},
            "title": f"Security notice {vid or 'without vulnerability identifier'} ({recipient_id})",
            "tracking": {
                "current_release_date": DATE, "initial_release_date": DATE,
                "id": f"{vid or 'CEI'}-{recipient_id}",
                "revision_history": [{"date": DATE, "number": "1", "summary": "Initial release."}],
                "status": "final", "version": "1"},
        }
    }
    if marking:
        doc["document"]["distribution"] = {"tlp": {"label": marking}}
    if notes:
        doc["document"]["notes"] = notes
    if branches or relationships:
        doc["product_tree"] = {}
        if branches:
            doc["product_tree"]["branches"] = branches
        if relationships:
            doc["product_tree"]["relationships"] = relationships
    if has_claims:
        vuln = {"product_status": product_status}
        if vid:
            vuln["ids"] = [{"system_name": "Synthetic", "text": vid}]
        if flags:
            vuln["flags"] = flags
        if threats:
            vuln["threats"] = threats
        if remediations:
            vuln["remediations"] = remediations
        doc["vulnerabilities"] = [vuln]
    return doc
