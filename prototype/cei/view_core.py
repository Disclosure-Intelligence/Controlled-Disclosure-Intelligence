"""CDI G3 checks directly on evidence, independent of exchange formats.

G3 consists of (i) closure under declared references, (ii) status-label
preservation and (iii) scope fidelity: a released status claim may cover only
configurations for which the complete assessed case G supports exactly that
label (cei.scope.fidelity). The check quantifies over the open attribute
space of the product family, not over the listed configurations, so a
broadened claim is rejected even if no counterexample configuration is
listed. The manufacturer's assessment itself is taken as given.
"""
from .content import collect
from .scope import fidelity, judge_claim, supports

STATUSES = frozenset(("affected", "not_affected", "fixed", "under_investigation"))


def claim_errors(case, view, support=None, mode="open"):
    """``mode="closed"`` reproduces the earlier G3 (caution rank over the listed
    configurations only); it exists for the ablation in the evaluation."""
    errors = []
    full = {u: len(x.levels) for u, x in case.units.items()}
    original = {c.claim: c.status for c in collect(case, full).claims}
    support = supports(case) if support is None else support
    for c in collect(case, view).claims:
        if c.status is None:
            continue
        if c.status not in STATUSES:
            errors.append(f"{c.claim}: unsupported released status {c.status!r}")
            continue
        if original.get(c.claim) != c.status:
            errors.append(f"{c.claim}: status differs from assessed source")
        if not c.identity or not c.identity.get("family"):
            errors.append(f"{c.claim}: status without product identity")
            continue
        scope = {**c.identity, "attrs": dict(c.attrs)}
        if mode == "closed":
            old = judge_claim(c.status, scope, case.configurations, case.assessment)
            if not old["covered"]:
                errors.append(f"{c.claim}: scope covers no modeled configuration")
            if old["unsafe"]:
                errors.append(f"{c.claim}: understated caution for {old['unsafe']}")
            continue
        verdict = fidelity(case, c.status, scope, support)
        if verdict["unsupported"]:
            errors.append(f"{c.claim}: {c.status} not supported for {verdict['unsupported']}")
    return errors


def vex_minimum_errors(case, view):
    """Minimum VEX elements (CISA, 2023; CSAF VEX profile tests 6.1.27.9/10):
    a released not_affected claim needs its justification (impact statement),
    a released affected claim needs at least one remediation (action statement)."""
    errors = []
    for c in collect(case, view).claims:
        if c.status == "not_affected" and c.justification is None:
            errors.append(f"{c.claim}: not_affected without justification")
        if c.status == "affected" and not c.remediations:
            errors.append(f"{c.claim}: affected without action statement")
    return errors


def has_status_claim(case, view) -> bool:
    return any(c.status is not None for c in collect(case, view).claims)


def view_errors(case, view, support=None, mode="open"):
    errors = []
    for uid, unit in case.units.items():
        if view.get(uid, 0):
            for dep, level in unit.requires:
                if view.get(dep, 0) < case.units[dep].index(level):
                    errors.append(f"{uid}: missing prerequisite {dep}:{level}")
    errors.extend(claim_errors(case, view, support, mode))
    if mode == "open":
        errors.extend(vex_minimum_errors(case, view))
    return errors
