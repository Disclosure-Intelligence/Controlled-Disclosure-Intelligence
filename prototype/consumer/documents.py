"""Read CSAF 2.0 and CycloneDX 1.6 documents as a downstream consumer would.

Independent of the ``cei`` package by design: this module only sees the
rendered document. It extracts, per product, the stated status, the product
scope (family, version or range, configuration properties), the actions
offered, and component references, and it reports structural problems.
"""
from __future__ import annotations

from dataclasses import dataclass, field

CEI_SCOPE_NS = "https://example.org/cei/scope"

CSAF_GROUPS = {"known_affected": "affected", "known_not_affected": "not_affected",
               "fixed": "fixed", "under_investigation": "under_investigation"}
CDX_STATES = {"exploitable": "affected", "not_affected": "not_affected",
              "resolved": "fixed", "in_triage": "under_investigation"}


@dataclass
class Statement:
    product: str
    status: str
    family: str | None
    version: str | None
    version_range: str | None
    conditions: dict
    actions: list = field(default_factory=list)  # [(kind, text)] kind in fix|interim


@dataclass
class Reading:
    statements: list = field(default_factory=list)
    components: list = field(default_factory=list)  # [(product, name, version or None)]
    problems: list = field(default_factory=list)    # structural or profile problems
    has_notice: bool = False


def read(doc: dict, fmt: str) -> Reading:
    return _read_csaf(doc) if fmt == "csaf" else _read_cdx(doc)


# --------------------------------------------------------------------- CSAF

def _csaf_products(node, path, table):
    for br in node or []:
        here = path + [(br["category"], br["name"])]
        if "product" in br:
            prod = br["product"]
            info = {"family": None, "version": None, "range": None, "conditions": {}}
            for cat, name in here:
                if cat == "product_name":
                    info["family"] = name
                elif cat == "product_version":
                    info["version"] = name
                elif cat == "product_version_range":
                    info["range"] = name
            helper = prod.get("product_identification_helper", {})
            for uri in helper.get("x_generic_uris", []):
                if uri.get("namespace") == CEI_SCOPE_NS:
                    key, _, value = uri["uri"].rpartition(":")[2].partition("=")
                    info["conditions"][key] = value
            table[prod["product_id"]] = info
        _csaf_products(br.get("branches"), here, table)


def _read_csaf(doc: dict) -> Reading:
    out = Reading()
    products = {}
    tree = doc.get("product_tree") or {}
    _csaf_products(tree.get("branches"), [], products)
    links = []
    for rel in tree.get("relationships", []):
        products.setdefault(rel["full_product_name"]["product_id"], None)
        links.append((rel["product_reference"], rel["relates_to_product_reference"], rel["category"]))
    for comp, parent, category in links:
        for ref in (comp, parent):
            if ref not in products:
                out.problems.append(f"undefined product id {ref}")
        if category == "default_component_of" and products.get(comp):
            info = products[comp]
            out.components.append((parent, info["family"], info["version"]))
    is_vex = doc["document"].get("category") == "csaf_vex"
    out.has_notice = any(n.get("title") == "Applicability" for n in doc["document"].get("notes", []))
    for vuln in doc.get("vulnerabilities", []):
        actions, impact = {}, set()
        for rem in vuln.get("remediations", []):
            kind = "fix" if rem["category"] == "vendor_fix" else (
                "interim" if rem["category"] in ("mitigation", "workaround") else "none")
            for pid in rem.get("product_ids", []):
                actions.setdefault(pid, []).append((kind, rem["details"]))
        for flag in vuln.get("flags", []):
            impact |= set(flag.get("product_ids", []))
        for threat in vuln.get("threats", []):
            if threat["category"] == "impact":
                impact |= set(threat.get("product_ids", []))
        referenced = set(actions) | impact
        status = vuln.get("product_status", {})
        for group, meaning in CSAF_GROUPS.items():
            for pid in status.get(group, []):
                referenced.add(pid)
                info = products.get(pid)
                if info is None:
                    continue
                out.statements.append(Statement(pid, meaning, info["family"], info["version"],
                                                info["range"], dict(info["conditions"]), actions.get(pid, [])))
        for pid in sorted(referenced):
            if products.get(pid, None) is None and pid not in products:
                out.problems.append(f"undefined product id {pid}")
        if is_vex:
            if "cve" not in vuln and not vuln.get("ids"):
                out.problems.append("VEX profile: missing vulnerability identifier")
            if not any(status.get(g) for g in CSAF_GROUPS):
                out.problems.append("VEX profile: missing product status")
            for pid in status.get("known_not_affected", []):
                if pid not in impact:
                    out.problems.append(f"VEX profile: impact statement missing for {pid}")
            for pid in status.get("known_affected", []):
                if pid not in actions:
                    out.problems.append(f"VEX profile: action statement missing for {pid}")
    return out


# ---------------------------------------------------------------- CycloneDX

def _cdx_components(nodes, parent, table, comps):
    for node in nodes or []:
        conditions = {}
        for prop in node.get("properties", []):
            if prop["name"].startswith("cei:scope:"):
                conditions[prop["name"].split(":", 2)[2]] = prop["value"]
        ref = node.get("bom-ref")
        if ref:
            table[ref] = {"family": node["name"], "version": node.get("version"), "conditions": conditions}
        if parent is not None:
            comps.append((parent, node["name"], node.get("version")))
        _cdx_components(node.get("components"), ref, table, comps)


def _read_cdx(doc: dict) -> Reading:
    out = Reading()
    table = {}
    _cdx_components(doc.get("components"), None, table, out.components)
    props = (doc.get("metadata") or {}).get("properties", [])
    out.has_notice = any(p["name"] == "cei:notice" for p in props)
    for vuln in doc.get("vulnerabilities", []):
        analysis = vuln.get("analysis", {})
        meaning = CDX_STATES.get(analysis.get("state"))
        responses = set(analysis.get("response", []))
        acts = []
        if "update" in responses and vuln.get("recommendation"):
            acts.append(("fix", vuln["recommendation"]))
        if "workaround_available" in responses and vuln.get("workaround"):
            acts.append(("interim", vuln["workaround"]))
        for aff in vuln.get("affects", []):
            info = table.get(aff["ref"])
            if info is None:
                out.problems.append(f"undefined bom-ref {aff['ref']}")
                continue
            version, vrange = info["version"], None
            for v in aff.get("versions", []):
                if "range" in v:
                    vrange, version = v["range"], None
                elif "version" in v:
                    version = v["version"]
            if meaning is not None:
                out.statements.append(Statement(aff["ref"], meaning, info["family"], version, vrange,
                                                dict(info["conditions"]), list(acts)))
    return out
