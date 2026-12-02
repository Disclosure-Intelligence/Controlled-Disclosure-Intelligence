"""Disclosure strategies CDI is compared with.

All strategies respect recipient eligibility. QUALIFIED_TEMPLATE checks that
published claims keep their complete source qualifiers and required fields
within the disclosure bounds. It does not search for a smaller equivalent view.

  FULL           the entire assessment record, ignoring permissions
  PERMITTED_MAX  every unit at its permitted maximum (field-level access control)
  STATUS_ONLY    product family, status and the fix if one exists
  TEMPLATE       a static per-role advisory template
  QUALIFIED_TEMPLATE  role template copying complete qualifying fields; conflicts escalate
  CHECKLIST_LOCAL  smallest alternative per hand-written checklist requirement,
                 chosen independently (manual redaction against a checklist)
  CEI_CHECKLIST  exact optimum with soundness, but a hand-written checklist
                 instead of decision equivalence (earlier design; ablation)
  CEI_NO_SOUND   exact optimum with decision equivalence, without G3 scope
                 fidelity and minimum VEX elements (ablation)
  CEI_CLOSED_G3  the earlier closed-world model: caution-rank G3 and recipient
                 contexts over the listed configurations only, no minimum VEX
                 elements (ablation)
  CEI            the full CDI model (archived strategy label)
"""
from __future__ import annotations

from .content import BUNDLE_TYPES, collect
from .model import Case, Policy, Recipient, View, bounds_for
from .select import Selection, select

STRATEGIES = ("FULL", "PERMITTED_MAX", "STATUS_ONLY", "TEMPLATE", "QUALIFIED_TEMPLATE", "CHECKLIST_LOCAL",
              "CEI_CHECKLIST", "CEI_NO_SOUND", "CEI_CLOSED_G3", "CEI")


def _claim_families(case: Case, claim: str) -> set:
    fams = set()
    for unit in case.units_of_claim(claim):
        for lvl in unit.levels:
            if unit.type == "product_identity":
                fams.add(lvl.value.get("family"))
            elif unit.type in BUNDLE_TYPES and "identity" in lvl.value:
                fams.add(lvl.value["identity"].get("family"))
    return fams


def _relevant_claims(case: Case, recipient: Recipient) -> list:
    family = recipient.sender_knowledge.get("family")
    if family is None:
        return list(case.claims)
    return [c for c in case.claims if family in _claim_families(case, c)]


def _close(case: Case, view: View) -> View:
    changed = True
    while changed:
        changed = False
        for uid, unit in case.units.items():
            if view[uid]:
                for dep, lvl in unit.requires:
                    need = case.units[dep].index(lvl)
                    if view[dep] < need:
                        view[dep] = need
                        changed = True
    return view


def _bound(case: Case, policy: Policy, recipient: Recipient, view: View) -> View:
    b = bounds_for(case, policy, recipient)
    return {u: max(b.lo[u], min(k, b.hi[u])) for u, k in view.items()}


def _set(case: Case, view: View, claim: str, unit_type: str, level: str) -> None:
    for unit in case.units_of_claim(claim):
        if unit.type == unit_type:
            names = [l.name for l in unit.levels]
            if level == "max":
                view[unit.id] = len(unit.levels)
            elif level in names:
                view[unit.id] = names.index(level) + 1


def _template(case: Case, recipient: Recipient) -> View:
    """Static per-role advisory: operators get the product notice or its fields,
    partners get findings, remediation records and component references."""
    view = case.empty_view()
    if recipient.kind == "authority":
        return {u: len(case.units[u].levels) for u in case.units}
    for claim in _relevant_claims(case, recipient):
        _set(case, view, claim, "product_identity", "max")
        _set(case, view, claim, "status", "max")
        if recipient.kind == "partner":
            _set(case, view, claim, "finding", "max")
            _set(case, view, claim, "remediation_record", "max")
            _set(case, view, claim, "component_reference", "max")
        else:
            _set(case, view, claim, "notice", "max")
            _set(case, view, claim, "scope_condition", "general")
            _set(case, view, claim, "justification", "category")
            for unit in case.units_of_claim(claim):
                if unit.type == "remediation":
                    view[unit.id] = len(unit.levels)
    return view


def qualified_template(case: Case, policy: Policy, recipient: Recipient) -> Selection:
    """Publish complete source qualifiers and action choices for the recipient's target.

    This fixed field policy uses no decision oracle, fidelity search or optimizer.
    An unavailable qualifying field, action, or prerequisite sends the request to
    review; never trim a condition to fit the permission. The least detailed
    ordinary action/justification record is used. Bundled notices use their
    published level; maintenance partners also receive permitted component IDs.
    """
    from .decision import RecipientTarget

    bounds = bounds_for(case, policy, recipient)
    if any(bounds.lo[u] > bounds.hi[u] for u in case.units):
        return Selection("ESCALATE", None, "required disclosure exceeds permission")

    full_view = {u: len(unit.levels) for u, unit in case.units.items()}
    target_claims = RecipientTarget(case, recipient).relevant_claims(full_view)
    if not target_claims:
        return Selection("ESCALATE", None, "no assessed claim covers the recipient target")

    # Include full qualifying fields for mandatory claims outside the target as well.
    claims = target_claims | {unit.claim for u, unit in case.units.items()
                              if unit.claim and bounds.lo[u]}
    view = dict(bounds.lo)
    for claim in claims:
        for unit in case.units_of_claim(claim):
            if unit.type in ("product_identity", "scope_condition", "status") + BUNDLE_TYPES:
                level = len(unit.levels)
            elif unit.type in ("remediation", "justification"):
                level = 1
            elif unit.type == "component_reference" and recipient.kind == "partner":
                level = bounds.hi[unit.id]
            else:
                continue
            view[unit.id] = max(view[unit.id], min(level, bounds.hi[unit.id]))

    _close(case, view)
    if any(view[u] > bounds.hi[u] for u in case.units):
        return Selection("ESCALATE", None, "a required prerequisite is not permitted")

    # Compare the meanings of the transmitted fields. A different record may
    # supply the same fields; a forbidden redundant record need not cause escalation.
    originals = {c.claim: c for c in collect(case, full_view).claims}
    emitted = {c.claim: c for c in collect(case, view).claims}
    def action_choices(levels):
        # Higher detail levels can append an explanation to an action's text.
        # Compare action choices at the base level of each disclosed action record.
        base = {u: min(k, 1) if case.units[u].type == "remediation" else k for u, k in levels.items()}
        return {c.claim: c.remediations for c in collect(case, base).claims}

    source_actions, emitted_actions = action_choices(full_view), action_choices(view)
    for claim in claims | {c.claim for c in emitted.values() if c.status}:
        source, actual = originals[claim], emitted[claim]
        if (not source.status or source.identity != actual.identity or source.status != actual.status
                or source.attrs != actual.attrs):
            return Selection("ESCALATE", None, "the complete source claim or qualifier is unavailable")
        if source.status == "not_affected" and actual.justification is None:
            return Selection("ESCALATE", None, "the source justification is unavailable")
        if source.status == "affected" and not actual.remediations:
            return Selection("ESCALATE", None, "the source action is unavailable")
        if any(action not in emitted_actions[claim] for action in source_actions[claim]):
            return Selection("ESCALATE", None, "a prescribed action cannot be included")
    return Selection("RELEASE", view, "", case.n_facts(view))


def _status_only(case: Case, recipient: Recipient) -> View:
    """Product, status and fix only. For claims recorded as bundles, the
    smallest status-bearing record and any record containing a vendor fix."""
    view = case.empty_view()
    for claim in _relevant_claims(case, recipient):
        _set(case, view, claim, "product_identity", "family")
        _set(case, view, claim, "status", "max")
        units = case.units_of_claim(claim)
        bundles = [u for u in units if u.type in BUNDLE_TYPES and "status" in u.levels[-1].value]
        if bundles and not any(u.type == "status" for u in units):
            smallest = min(bundles, key=lambda u: (len(u.levels[-1].facts), u.id))
            view[smallest.id] = len(smallest.levels)
        for unit in units:
            rems = ([unit.levels[-1].value] if unit.type == "remediation"
                    else unit.levels[-1].value.get("remediations", []) if unit.type == "remediation_record" else [])
            if any(r.get("category") == "vendor_fix" for r in rems):
                view[unit.id] = len(unit.levels)
    return view


def _checklist_local(case: Case, recipient: Recipient) -> View:
    view = case.empty_view()
    for req in recipient.checklist:
        best = min(req, key=lambda alt: (len(set().union(*(case.units[u].facts(case.units[u].index(l)) for u, l in alt))),
                                         sorted(alt)))
        for uid, lvl in best:
            view[uid] = max(view[uid], case.units[uid].index(lvl))
    return view


def run_strategy(name: str, case: Case, policy: Policy, recipient: Recipient, fmt: str) -> Selection:
    if name == "CEI":
        return select(case, policy, recipient, fmt, soundness=True)
    if name == "CEI_NO_SOUND":
        return select(case, policy, recipient, fmt, soundness=False)
    if name == "CEI_CLOSED_G3":
        return select(case, policy, recipient, fmt, g3="closed")
    if name == "CEI_CHECKLIST":
        return select(case, policy, recipient, fmt, soundness=True, equivalence="checklist")
    if not policy.eligible(recipient.role):
        return Selection("NO_RELEASE", None, "recipient not eligible")
    if name == "QUALIFIED_TEMPLATE":
        return qualified_template(case, policy, recipient)
    if name == "FULL":
        view = {u: len(case.units[u].levels) for u in case.units}
        return Selection("RELEASE", view, "", case.n_facts(view))
    if name == "PERMITTED_MAX":
        b = bounds_for(case, policy, recipient)
        view = dict(b.hi)
    elif name == "STATUS_ONLY":
        view = _status_only(case, recipient)
    elif name == "TEMPLATE":
        view = _template(case, recipient)
    elif name == "CHECKLIST_LOCAL":
        view = _checklist_local(case, recipient)
    else:
        raise ValueError(name)
    view = _bound(case, policy, recipient, _close(case, view))
    return Selection("RELEASE", view, "", case.n_facts(view))
