"""Recipient decision procedures applied to what a document says.

Operators decide about their own installation, using only facts they know
about it. Maintenance partners decide whether they can check the affected
component. These procedures stand in for an independent decision
consumer; for the paper they should be reviewed or replaced by annotators.
"""
from __future__ import annotations

from .documents import Reading


def _vkey(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else x for x in v.split("."))


def _range_contains(vers: str, version: str) -> bool:
    body = vers.split("/", 1)[1]
    if body == "*":
        return True
    for term in body.split("|"):
        op = next((o for o in (">=", "<=", "!=", ">", "<", "=") if term.startswith(o)), "=")
        bound = term[len(op):] if term.startswith(op) else term
        a, b = _vkey(version), _vkey(bound)
        if not {">=": a >= b, "<=": a <= b, ">": a > b, "<": a < b, "=": a == b, "!=": a != b}[op]:
            return False
    return True


def applies(stmt, installed: dict, known: set) -> str:
    """'yes', 'no' or 'unknown' from the operator's point of view."""
    if stmt.family != installed["family"]:
        return "no"
    if stmt.version is not None and stmt.version != installed["version"]:
        return "no"
    if stmt.version_range is not None and not _range_contains(stmt.version_range, installed["version"]):
        return "no"
    unknown = False
    for key, value in stmt.conditions.items():
        if key not in known:
            unknown = True
        elif installed["attrs"].get(key) != value:
            return "no"
    return "unknown" if unknown else "yes"


def operator_decision(reading: Reading, installed: dict, known: set, can_patch_now: bool) -> str:
    verdicts = [(s, applies(s, installed, known)) for s in reading.statements]
    affected = [s for s, v in verdicts if s.status == "affected" and v == "yes"]
    if affected:
        kinds = {k for s in affected for k, _ in s.actions}
        if can_patch_now and "fix" in kinds:
            return "apply_fix"
        if "interim" in kinds:
            return "apply_mitigation"
        return "insufficient"
    pending = [s for s, v in verdicts
               if v in ("yes", "unknown") and (s.status == "under_investigation"
                                               or (s.status == "affected" and v == "unknown"))]
    if pending:
        return "inspect_setting" if any(s.actions for s in pending) else "contact_manufacturer"
    if any(s.status in ("not_affected", "fixed") and v == "yes" for s, v in verdicts):
        return "no_action"
    return "contact_manufacturer"


def partner_decision(reading: Reading) -> str:
    concerned = {s.product for s in reading.statements if s.status in ("affected", "under_investigation")}
    named = [(p, n, v) for p, n, v in reading.components if p in concerned]
    if any(v for _, _, v in named):
        return "check_component"
    return "insufficient"


def decide(reading: Reading, recipient: dict, configurations: list) -> str:
    kind = recipient.get("kind", "operator")
    if kind == "authority":
        return "n/a"
    if kind == "partner":
        return partner_decision(reading)
    actual = recipient["actual"]
    installed = next(c for c in configurations if c["id"] == actual["config"])
    return operator_decision(reading, installed, set(actual.get("knownAttrs", [])),
                             bool(actual.get("canPatchNow", False)))
