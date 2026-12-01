"""Exact selection of a minimal feasible view: fewest distinct revealed facts.

Feasibility (Section 3 of the paper):
  * per-unit bounds: obligation o_x <= level <= permission a_x
  * closure: a released unit forces its declared dependencies
  * G3: evidence closure, exact status-label preservation and scope
    fidelity over the open attribute space (precomputed per claim), plus the
    minimum VEX elements of a released claim (justification / action)
  * at least one status applies to a possible installation in the request
  * decision equivalence: for every recipient state the sender considers
    possible, the recipient decides the same with the view as with the full
    assessment (cei.decision). This replaces hand-written requirement lists.

The first three are posted to CP-SAT. Decision equivalence is a black-box
test on the selected evidence view, so candidates are enumerated in order
of an increasing number of distinct revealed facts: for each count c, all
views satisfying the posted constraints that reveal exactly c facts are
enumerated and tested; the first count with an equivalent view gives the
selection. No feasible view reveals a strict subset of its facts. Views with
the same number of facts are ordered deterministically (fewer released
units, then lexicographically); Section 5 reports where this matters.

Mode ``equivalence="checklist"`` reproduces the earlier design, in which a
hand-written requirement list stands in for decision equivalence. It is kept
as an ablation.

The module is organized by the steps of the disclosure process
(process/disclosure_process.bpmn): reference_step (step 2), bound_conflicts
(gateway after steps 3-4), select_view (step 5) and check_notice (step 6).
Steps 1, 3 and 4 are DMN decisions.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass

from ortools.sat.python import cp_model

from .decision import Oracle, RecipientTarget
from .model import Bounds, Case, Policy, Recipient, View, bounds_for
from .scope import supports
from .view_core import claim_errors, vex_minimum_errors, view_errors


@dataclass
class Selection:
    outcome: str            # RELEASE | ESCALATE | NO_RELEASE
    view: View | None
    reason: str = ""
    n_facts: int = 0        # distinct facts the released view reveals
    candidates: int = 0     # views tested against the decision oracle


# ------------------------------------------------------------ claim tables

def claim_tables(case: Case, fmt: str, g3: str = "open") -> dict:
    """Admissible per-claim G3 combinations for the current assessed case G:
    scope fidelity, label preservation and the minimum VEX elements.

    Do not cache by case id/path: two versions of G may have different
    assessments even when their id and path are unchanged.
    fmt is ignored (legacy API argument); selection is format-independent.
    """
    support = supports(case)
    tables = {}
    for claim in case.claims:
        units = [u.id for u in case.units_of_claim(claim)]
        ranges = [range(len(case.units[u].levels) + 1) for u in units]
        allowed = set()
        for combo in itertools.product(*ranges):
            view = case.empty_view()
            view.update(dict(zip(units, combo)))
            if g3 == "closed":
                if not claim_errors(case, view, support, "closed"):
                    allowed.add(combo)
            elif not claim_errors(case, view, support) and not vex_minimum_errors(case, view):
                allowed.add(combo)
        tables[claim] = (units, allowed)
    return tables


# --------------------------------------------------------------- CP-SAT model

def _build(case: Case, lo: dict, hi: dict, tables: dict | None, checklist: list | None):
    m = cp_model.CpModel()
    lvl, ge = {}, {}
    for uid, unit in case.units.items():
        lvl[uid] = m.NewIntVar(lo[uid], hi[uid], uid)
        ge[uid] = {}
        for k in range(1, len(unit.levels) + 1):
            b = m.NewBoolVar(f"{uid}>={k}")
            m.Add(lvl[uid] >= k).OnlyEnforceIf(b)
            m.Add(lvl[uid] < k).OnlyEnforceIf(b.Not())
            ge[uid][k] = b
    for uid, unit in case.units.items():
        for dep, dep_level in unit.requires:
            m.AddImplication(ge[uid][1], ge[dep][case.units[dep].index(dep_level)])
    for r, req in enumerate(checklist or []):
        alts = []
        for a, alt in enumerate(req):
            sel = m.NewBoolVar(f"req{r}alt{a}")
            for uid, level_name in alt:
                m.AddImplication(sel, ge[uid][case.units[uid].index(level_name)])
            alts.append(sel)
        m.AddBoolOr(alts)
    if tables is not None:
        for units, allowed in tables.values():
            m.AddAllowedAssignments([lvl[u] for u in units], sorted(allowed))
    # Objective: number of distinct facts revealed. A fact is revealed if some
    # unit is released at a level that states it (levels nest, so the lowest
    # such level suffices). Fewest distinct facts implies minimality: no
    # feasible view reveals a strict subset of the selected view's facts.
    revealed = {}
    for uid, unit in case.units.items():
        for k in range(1, len(unit.levels) + 1):
            for fact in unit.facts(k) - unit.facts(k - 1):
                revealed.setdefault(fact, []).append(ge[uid][k])
    terms = []
    for fact, ways in sorted(revealed.items()):
        f = m.NewBoolVar(f"fact:{fact}")
        m.AddMaxEquality(f, ways)
        terms.append(f)
    return m, lvl, sum(terms)


def _min_facts(case, lo, hi, tables, checklist) -> int | None:
    m, _, n = _build(case, lo, hi, tables, checklist)
    m.Minimize(n)
    s = cp_model.CpSolver()
    s.parameters.num_workers = 1
    status = s.Solve(m)
    if status == cp_model.OPTIMAL:
        return int(round(s.ObjectiveValue()))
    if status == cp_model.INFEASIBLE:
        return None
    raise RuntimeError("solver did not prove optimality")


def _views_at(case, lo, hi, tables, checklist, c) -> list:
    m, lvl, n = _build(case, lo, hi, tables, checklist)
    m.Add(n == c)
    out = []

    class _Collect(cp_model.CpSolverSolutionCallback):
        def on_solution_callback(self):
            out.append({u: self.Value(v) for u, v in lvl.items()})

    s = cp_model.CpSolver()
    s.parameters.enumerate_all_solutions = True
    s.parameters.num_workers = 1
    s.Solve(m, _Collect())
    return out


def tie_key(view: View) -> tuple:
    released = sorted((u, k) for u, k in view.items() if k)
    return (len(released), released)


def _search(case, lo, hi, tables, checklist, accept):
    """View with the fewest distinct facts satisfying the posted constraints and ``accept``."""
    start = _min_facts(case, lo, hi, tables, checklist)
    if start is None:
        return None, 0
    top = len(case.facts({u: len(case.units[u].levels) for u in case.units}))
    tested = 0
    for c in range(start, top + 1):
        views = _views_at(case, lo, hi, tables, checklist, c)
        ok = []
        for v in views:
            tested += 1
            if accept(v):
                ok.append(v)
        if ok:
            return (min(ok, key=tie_key), c), tested
    return None, tested


# ------------------------------------------------------- process steps 2-6
#
# The executable process (process/disclosure_process.bpmn, run by cei.engine)
# calls these functions from its service tasks; select() below composes the
# same steps directly. Step numbers refer to the BPMN and to the paper.

REASON_NO_CONTEXT = "no configuration matches the sender's knowledge of the recipient"
REASON_INSUFFICIENT = "assessed evidence is insufficient for the recipient's decision"
REASON_NO_CLAIM = "no assessed claim applies to the recipient's possible configurations"


def reference_step(case: Case, recipient: Recipient, fmt: str, open_world: bool = True) -> tuple:
    """Step 2: recipient contexts and reference decisions y_s(kappa) (Eq. cei-reference).

    Returns the oracle and an escalation reason ('' if every reference
    decision is determined)."""
    oracle = Oracle(case, recipient, fmt, open_world)
    if not oracle.states:
        return oracle, REASON_NO_CONTEXT
    if oracle.insufficient:
        return oracle, REASON_INSUFFICIENT
    return oracle, ""


def bounds_from_levels(case: Case, max_levels: dict, min_levels: dict) -> Bounds:
    """Steps 3-4 produce level names per unit (DMN outputs); map them to indices."""
    return Bounds({u: case.units[u].index(min_levels[u]) for u in case.units},
                  {u: case.units[u].index(max_levels[u]) for u in case.units})


def bound_conflicts(case: Case, b: Bounds) -> list:
    """Units whose obligation exceeds the permission (o_x not below a_x): no view exists."""
    return sorted(u for u in case.units if b.lo[u] > b.hi[u])


def select_view(case: Case, recipient: Recipient, fmt: str, b: Bounds, soundness: bool = True,
                equivalence: str = "decision", oracle: Oracle | None = None, g3: str = "open") -> Selection:
    """Step 5: select minimal G1--G3 view independently of format.

    ``g3="closed"`` reproduces the earlier closed-world model (ablation only):
    caution-rank G3 over the listed configurations, no minimum VEX elements,
    and (via ``select``) recipient contexts restricted to listed configurations."""
    tables = claim_tables(case, fmt, g3) if soundness else None
    full_hi = {u: len(case.units[u].levels) for u in case.units}
    if recipient.kind == "operator" and recipient.sender_knowledge.get("family"):
        # Exact pruning: an operator's decision depends only on claims about its
        # own product family (decision._applies), so an unobligated unit of
        # another product's claim can only add facts. Fixing it to 0 removes no
        # minimal feasible view (G1 lower bound 0, references stay within a claim,
        # G3 and the minimum VEX elements are per claim).
        # Keep the whole claim if it contains an obligatory record or
        # another claim/case-level record points into it.
        kept_claims = {unit.claim for u, unit in case.units.items()
                       if unit.claim is not None and (b.lo[u] or case.relevant(unit, recipient))}
        for unit in case.units.values():
            for dep, _ in unit.requires:
                dep_claim = case.units[dep].claim
                if dep_claim != unit.claim:
                    kept_claims.add(dep_claim)
        if equivalence == "checklist":
            kept_claims.update(case.units[u].claim for req in recipient.checklist
                               for alt in req for u, _ in alt)
        irrelevant = {u for u, unit in case.units.items()
                      if unit.claim is not None and unit.claim not in kept_claims}
        b = Bounds(b.lo, {u: (0 if u in irrelevant else k) for u, k in b.hi.items()})
        full_hi = {u: (0 if u in irrelevant else k) for u, k in full_hi.items()}
    if equivalence == "checklist":
        checklist, accept = recipient.checklist, (lambda v: True)
    else:
        oracle = oracle or Oracle(case, recipient, fmt)
        checklist, accept = None, oracle.equivalent
    target = RecipientTarget(case, recipient, oracle.states if oracle else None)
    support = supports(case)
    # A faithful relevant claim must intersect some same-label support.
    # This proves infeasibility up front for a wholly unassessed target.
    if soundness and g3 == "open" and not any(
            target.intersects(box) for boxes in support.values() for box in boxes):
        return Selection("ESCALATE", None, REASON_NO_CLAIM)

    def fully_feasible(view):
        if not target.relevant_claims(view) or not accept(view):
            return False
        if not soundness:
            return True  # deliberately weaker CEI_NO_SOUND ablation
        # Only G1--G3 constrain feasibility, not a format schema.
        return not view_errors(case, view, support, g3)

    result, tested = _search(case, b.lo, b.hi, tables, checklist, fully_feasible)
    if result is None:
        if _search(case, b.lo, full_hi, tables, checklist, fully_feasible)[0] is not None:
            reason = "the recipient's permissions exclude every sound, task-sufficient view"
        else:
            reason = "no sound, task-sufficient view exists under the obligations"
        return Selection("ESCALATE", None, reason, candidates=tested)
    view, best = result
    return Selection("RELEASE", view, "", best, tested)


def check_notice(case: Case, view: View, fmt: str, recipient_id: str) -> tuple:
    """Legacy service name: G3 recheck on the evidence view, not a document."""
    return dict(view), view_errors(case, view)


# ------------------------------------------------------------------- select

def select(case: Case, policy: Policy, recipient: Recipient, fmt: str,
           soundness: bool = True, equivalence: str = "decision", g3: str = "open") -> Selection:
    """Steps 1-6 of the disclosure process, composed without the process engine.

    The engine (cei.engine) runs the same steps from the BPMN model; a test
    checks that both give identical results. ``soundness=False`` and
    ``equivalence="checklist"`` are ablations used only by the evaluation."""
    if not policy.eligible(recipient.role):                                 # step 1
        return Selection("NO_RELEASE", None, "recipient not eligible")
    oracle = None
    if equivalence == "checklist":
        full_hi = {u: len(case.units[u].levels) for u in case.units}
        zero = {u: 0 for u in case.units}
        if _min_facts(case, zero, full_hi, None, recipient.checklist) is None:
            return Selection("ESCALATE", None, "assessed evidence is insufficient for the checklist")
    else:
        oracle, reason = reference_step(case, recipient, fmt, g3 == "open")  # step 2
        if reason:
            return Selection("ESCALATE", None, reason)
    b: Bounds = bounds_for(case, policy, recipient)                         # steps 3-4
    conflicts = bound_conflicts(case, b)
    if conflicts:
        return Selection("ESCALATE", None, "obligation exceeds permission: " + ", ".join(conflicts))
    sel = select_view(case, recipient, fmt, b, soundness, equivalence, oracle, g3)  # step 5
    if sel.outcome != "RELEASE" or not soundness or g3 != "open":
        return sel
    _, problems = check_notice(case, sel.view, fmt, recipient.id)          # step 6
    if problems:
        return Selection("ESCALATE", None, "view failed G3: " + "; ".join(problems))
    return sel


# -------------------------------------------------------- brute-force check

def brute_force(case: Case, policy: Policy, recipient: Recipient, fmt: str) -> tuple | None:
    """Exhaustive reference selection for the full model (tests on small cases)."""
    b = bounds_for(case, policy, recipient)
    oracle = Oracle(case, recipient, fmt)
    target = RecipientTarget(case, recipient, oracle.states)
    uids = list(case.units)
    candidates = []
    for combo in itertools.product(*[range(b.lo[u], b.hi[u] + 1) for u in uids]):
        view = dict(zip(uids, combo))
        if not _closed(case, view):
            continue
        if view_errors(case, view):
            continue
        candidates.append(((case.n_facts(view),) + tie_key(view), view))
    candidates.sort(key=lambda kv: kv[0])
    for key, view in candidates:
        if target.relevant_claims(view) and oracle.equivalent(view):
            return view, key[0]
    return None


def _closed(case, view) -> bool:
    for uid, unit in case.units.items():
        if view[uid]:
            for dep, lvl in unit.requires:
                if view[dep] < case.units[dep].index(lvl):
                    return False
    return True


def _sound(view, tables) -> bool:
    return all(tuple(view[u] for u in units) in allowed for units, allowed in tables.values())
