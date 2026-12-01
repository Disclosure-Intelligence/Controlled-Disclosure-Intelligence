"""Render a view as a CycloneDX 1.6 BOM with VEX vulnerability statements."""
from __future__ import annotations

import uuid

from .content import collect
from .model import Case, View

DATE = "2026-10-14T00:00:00Z"
STATE = {"affected": "exploitable", "not_affected": "not_affected",
         "fixed": "resolved", "under_investigation": "in_triage"}
VERSION_STATUS = {"affected": "affected", "not_affected": "unaffected",
                  "fixed": "unaffected", "under_investigation": "unknown"}


def bom_ref(claim: str) -> str:
    return f"CEI-{claim}"


def render(case: Case, view: View, recipient_id: str, marking: str | None = None) -> dict:
    content = collect(case, view)
    vid = (content.vulnerability or {}).get("id")
    components, vulnerabilities = [], []
    for cc in content.claims:
        ref = bom_ref(cc.claim)
        if cc.identity is not None:
            comp = {"type": case.vulnerability.get("productType", "device"),
                    "bom-ref": ref, "name": cc.identity["family"]}
            if "version" in cc.identity:
                comp["version"] = cc.identity["version"]
            if cc.attrs:
                # Standard, human-readable field first; CEI properties for machine matching.
                comp["description"] = "Statement applies only if " + ", ".join(
                    f"{k}={v}" for k, v in sorted(cc.attrs.items())) + "."
                comp["properties"] = [{"name": f"cei:scope:{k}", "value": v} for k, v in sorted(cc.attrs.items())]
            if cc.component is not None:
                sub = {"type": cc.component.get("type", case.vulnerability.get("componentType", "firmware")),
                       "bom-ref": ref + "-COMP", "name": cc.component["name"]}
                if "version" in cc.component:
                    sub["version"] = cc.component["version"]
                if "supplier" in cc.component:
                    sub["supplier"] = {"name": cc.component["supplier"]}
                comp["components"] = [sub]
            components.append(comp)
        if cc.status is None:
            continue
        analysis = {"state": STATE[cc.status]}
        if cc.justification is not None:
            analysis["justification"] = cc.justification["cdx_justification"]
            if "detail" in cc.justification:
                analysis["detail"] = cc.justification["detail"]
        responses, workaround, recommendation = [], [], []
        for r in cc.remediations:
            if r["category"] == "vendor_fix":
                responses.append("update")
                recommendation.append(r["details"])
            else:  # CycloneDX has no separate 'mitigation' category
                responses.append("workaround_available")
                workaround.append(r["details"])
        if responses:
            analysis["response"] = sorted(set(responses))
        affects = {"ref": ref}
        ident = cc.identity or {}
        if "version" in ident:
            affects["versions"] = [{"version": ident["version"], "status": VERSION_STATUS[cc.status]}]
        elif "range" in ident:
            affects["versions"] = [{"range": ident["range"], "status": VERSION_STATUS[cc.status]}]
        vuln = {"bom-ref": f"V-{cc.claim}", "analysis": analysis, "affects": [affects]}
        if vid:
            vuln["id"] = vid
            vuln["source"] = {"name": "Synthetic"}
        if recommendation:
            vuln["recommendation"] = " ".join(recommendation)
        if workaround:
            vuln["workaround"] = " ".join(workaround)
        vulnerabilities.append(vuln)

    properties = [{"name": f"cei:note:{n['title']}", "value": n["text"]} for n in content.notes]
    if marking:
        # CycloneDX 1.6 has no TLP field (1.7 adds metadata.distributionConstraints.tlp).
        properties.append({"name": "cei:tlp", "value": marking})
    if not vulnerabilities:
        properties.append({"name": "cei:notice",
                           "value": "No assessment in this document applies to your product. Contact the manufacturer."})
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"https://example.org/cei/{case.id}/{recipient_id}")
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{serial}",
           "version": 1,
           "metadata": {"timestamp": DATE,
                        "supplier": {"name": case.manufacturer}}}
    if properties:
        bom["metadata"]["properties"] = properties
    if components:
        bom["components"] = components
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities
    return bom
