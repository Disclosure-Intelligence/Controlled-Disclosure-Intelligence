"""Case model and policy evaluation for the CEI demonstrator.

A *view* maps every unit id to a level index: 0 is omission (bottom),
k >= 1 selects ``unit.levels[k-1]``. Levels of a unit are ordered by
information refinement: each level reveals strictly more facts than the one
below it. A view is judged by the set of distinct facts it reveals.
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

DMN_NS = {"d": "https://www.omg.org/spec/DMN/20191111/MODEL/"}
STATUSES = ("affected", "not_affected", "fixed", "under_investigation")

View = dict  # unit id -> level index


@dataclass(frozen=True)
class Level:
    name: str
    facts: tuple          # the facts this representation reveals
    value: object
    sensitive: bool = False



@dataclass(frozen=True)
class Unit:
    id: str
    type: str
    claim: str | None
    levels: tuple
    requires: tuple = ()  # ((unit id, level name), ...)

    def index(self, level_name: str) -> int:
        if level_name == "none":
            return 0
        if level_name == "max":
            return len(self.levels)
        if level_name == "min":
            return 1
        for i, lvl in enumerate(self.levels, start=1):
            if lvl.name == level_name:
                return i
        raise KeyError(f"unit {self.id} has no level {level_name!r}")

    def facts(self, k: int) -> set:
        """Facts revealed at level k, keyed by the claim (or the unit for notes)."""
        if k == 0:
            return set()
        key = self.claim or self.id
        return {(key, f) for f in self.levels[k - 1].facts}

    def level(self, k: int) -> Level | None:
        return None if k == 0 else self.levels[k - 1]


@dataclass
class Recipient:
    """A recipient as the sender knows it.

    ``sender_knowledge`` holds what the sender knows about the recipient's
    installation (family, version, optionally attrs, knownAttrs, canPatchNow);
    the sender's decision model considers every recipient state consistent
    with it. ``actual`` is ground truth used only by the evaluation side.
    ``checklist`` is a hand-written requirement list (requirements ->
    alternatives -> [(unit, level name)]); CEI does not use it, the
    checklist-based baselines do.
    """
    id: str
    role: str
    kind: str
    sender_knowledge: dict
    actual: dict
    checklist: list
    task_rules: dict | None = None
    phase: str | None = None      # disclosure phase override (e.g. actively_exploited)


@dataclass
class Case:
    id: str
    title: str
    manufacturer: str
    vulnerability: dict
    configurations: list
    assessment: dict
    claims: list
    units: dict
    recipients: dict
    path: Path | None = None
    task_rules: dict | None = None
    attribute_domains: dict | None = None   # family -> attr -> {"values": [...], "closed": bool}

    def phase_for(self, recipient: "Recipient") -> str:
        """Disclosure phase used as DMN input (CRA trigger, embargo, ...)."""
        return recipient.phase or self.vulnerability.get("phase", "unspecified")

    def relevant(self, unit: "Unit", recipient: "Recipient") -> bool:
        """Does a unit concern the recipient's product (DMN input for obligations)?"""
        family = recipient.sender_knowledge.get("family")
        if unit.claim is None or family is None:
            return True
        for u in self.units_of_claim(unit.claim):
            for level in u.levels:
                if u.type == "product_identity":
                    identity = level.value
                elif u.type in ("notice", "finding", "remediation_record"):
                    identity = level.value.get("identity", {})
                else:
                    continue
                if identity.get("family") == family:
                    return True
        return False

    def units_of_claim(self, claim: str) -> list:
        return [u for u in self.units.values() if u.claim == claim]

    def unit_of_type(self, claim: str, unit_type: str) -> Unit | None:
        for u in self.units_of_claim(claim):
            if u.type == unit_type:
                return u
        return None

    def empty_view(self) -> View:
        return {uid: 0 for uid in self.units}

    def facts(self, view: View) -> set:
        """Distinct facts a view reveals; a fact stated by two units counts once."""
        out = set()
        for u, k in view.items():
            out |= self.units[u].facts(k)
        return out

    def atomic_evidence(self, view: View) -> set:
        """Map record/detail-level selections to the atomic evidence of Ch. 3.

        An atom is (claim-or-unit ID, fact key).  A detail level contributes
        exactly the fact keys listed in its declared `facts` field.  Shared
        facts are counted once.  This mapping is the formal V subset X
        interpretation of the record-oriented input representation.
        """
        return self.facts(view)

    def evidence_universe(self) -> set:
        """All atoms X available in the complete assessed case G."""
        return self.atomic_evidence({uid: len(u.levels) for uid, u in self.units.items()})

    def n_facts(self, view: View) -> int:
        """Cardinality of the disclosed atomic evidence set V."""
        return len(self.atomic_evidence(view))

    def sensitive_units(self, view: View) -> list:
        return sorted(u for u, k in view.items() if k and self.units[u].level(k).sensitive)


def load_case(path: str | Path) -> Case:
    path = Path(path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    units = {}
    for u in raw["units"]:
        levels = tuple(Level(l["name"], tuple(l["facts"]), l["value"], bool(l.get("sensitive", False)))
                       for l in u["levels"])
        for a, b in zip(levels, levels[1:]):
            if not set(a.facts) < set(b.facts):
                raise ValueError(f"unit {u['id']}: level {b.name} must reveal strictly more facts than {a.name}")
        if levels and not levels[0].facts:
            raise ValueError(f"unit {u['id']}: level {levels[0].name} reveals no fact")
        for level in levels:
            if len(set(level.facts)) != len(level.facts):
                raise ValueError(f"unit {u['id']}: duplicate atomic fact keys at {level.name}")
            if not all(isinstance(f, str) and f for f in level.facts):
                raise ValueError(f"unit {u['id']}: every atomic fact needs a nonempty string key")
        units[u["id"]] = Unit(u["id"], u["type"], u.get("claim"), levels,
                              tuple(tuple(r) for r in u.get("requires", [])))
    for u in units.values():
        for dep, lvl in u.requires:
            units[dep].index(lvl)  # raises on unknown references
    recipients = {}
    for r in raw["recipients"]:
        checklist = [[[(uid, lvl) for uid, lvl in alt] for alt in req] for req in r.get("checklist", [])]
        for req in checklist:
            for alt in req:
                for uid, lvl in alt:
                    units[uid].index(lvl)
        recipients[r["id"]] = Recipient(r["id"], r["role"], r.get("kind", "operator"),
                                        r.get("senderKnowledge", {}), r.get("actual", {}), checklist, r.get("taskRules"),
                                        r.get("phase"))
    case = Case(raw["id"], raw["title"], raw["manufacturer"], raw["vulnerability"],
                raw["configurations"], raw["assessment"], raw["claims"], units, recipients, path, raw.get("taskRules"),
                raw.get("attributeDomains"))
    from .decision import validate_task_rules
    if case.task_rules is not None:
        validate_task_rules(case.task_rules)
    for recipient in case.recipients.values():
        if recipient.task_rules is not None:
            validate_task_rules(recipient.task_rules)
    for cfg in case.configurations:
        if cfg["id"] not in case.assessment:
            raise ValueError(f"configuration {cfg['id']} has no assessed status")
    _check_assessed_claims(case)
    return case


def _check_assessed_claims(case: Case) -> None:
    """The complete case G must not contradict itself: a G claim (at its most
    specific level) may not cover a configuration assessed with another label."""
    from .content import collect
    from .scope import covers
    full = {u: len(x.levels) for u, x in case.units.items()}
    for cc in collect(case, full).claims:
        if cc.status is None or not cc.identity:
            continue
        scope = {**cc.identity, "attrs": dict(cc.attrs)}
        for cfg in case.configurations:
            sigma = case.assessment[cfg["id"]]
            if covers(scope, cfg) and sigma not in ("not_assessed", cc.status):
                raise ValueError(f"claim {cc.claim} ({cc.status}) covers {cfg['id']} assessed as {sigma}")
        if not any(covers(scope, cfg) and case.assessment[cfg["id"]] == cc.status for cfg in case.configurations):
            raise ValueError(f"claim {cc.claim} ({cc.status}) is not anchored in an assessed configuration")


# --------------------------------------------------------------------------- DMN

def _entry(text: str) -> str | bool | None:
    """Rule entries are Python literals as evaluated by SpiffWorkflow:
    a quoted string, True/False, or '-' (any value)."""
    text = (text or "").strip()
    if text in ("-", ""):
        return None
    if text in ("True", "False"):
        return text == "True"
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return text[1:-1]
    raise ValueError(f"unsupported DMN entry {text!r}; use a quoted string, True/False or '-'")


@dataclass
class Policy:
    """A lightweight evaluator of the three DMN decisions (eligibility,
    permission, obligation). The executable process evaluates the same files
    with the SpiffWorkflow DMN engine (cei.engine); a test checks that both
    produce the same bounds. Baselines and ablations use this evaluator."""
    tables: dict = field(default_factory=dict)  # decision id -> (hit policy, [(inputs, outputs)])

    def _evaluate(self, decision: str, *inputs: str) -> list:
        hit, rules = self.tables[decision]
        matches = [outs for ins, outs in rules
                   if all(e is None or e == v for e, v in zip(ins, inputs))]
        if not matches:
            raise LookupError(f"no rule in {decision} matches {inputs}")
        if hit == "UNIQUE" and len(matches) > 1:
            raise LookupError(f"UNIQUE hit policy violated in {decision} for {inputs}")
        return matches[0]

    def eligible(self, role: str) -> bool:
        return self._evaluate("eligibility", role)[0] is True

    def max_index(self, role: str, unit: Unit) -> int:
        return unit.index(self._evaluate("permission", role, unit.type)[0])

    def min_index(self, role: str, unit: Unit, phase: str = "unspecified", relevant: bool = True) -> int:
        return unit.index(self._evaluate("obligation", role, unit.type, phase, relevant)[0])

    def marking(self, role: str) -> str | None:
        """Distribution marking (TLP label) attached to a release for this role."""
        if "marking" not in self.tables:
            return None
        return self._evaluate("marking", role)[0]


def load_policy(source: str | Path) -> Policy:
    """Load every decision from a DMN file or from all ``*.dmn`` files in a directory."""
    source = Path(source)
    files = sorted(source.glob("*.dmn")) if source.is_dir() else [source]
    policy = Policy()
    for path in files:
        root = ET.parse(path).getroot()
        for decision in root.findall("d:decision", DMN_NS):
            table = decision.find("d:decisionTable", DMN_NS)
            hit = table.attrib.get("hitPolicy", "UNIQUE")
            n_in = len(table.findall("d:input", DMN_NS))
            rules = []
            for rule in table.findall("d:rule", DMN_NS):
                ins = [_entry(e.find("d:text", DMN_NS).text) for e in rule.findall("d:inputEntry", DMN_NS)]
                outs = [_entry(e.find("d:text", DMN_NS).text) for e in rule.findall("d:outputEntry", DMN_NS)]
                if len(ins) != n_in:
                    raise ValueError(f"rule in {decision.attrib['id']} has wrong input arity")
                rules.append((ins, outs))
            if decision.attrib["id"] in policy.tables:
                raise ValueError(f"decision {decision.attrib['id']} defined twice")
            policy.tables[decision.attrib["id"]] = (hit, rules)
    for needed in ("eligibility", "permission", "obligation"):
        if needed not in policy.tables:
            raise ValueError(f"policy {source} lacks decision {needed!r}")
    return policy


@dataclass
class Bounds:
    lo: dict  # unit id -> obligation index (o_x)
    hi: dict  # unit id -> permission index (a_x)


def bounds_for(case: Case, policy: Policy, recipient: Recipient) -> Bounds:
    lo, hi = {}, {}
    phase = case.phase_for(recipient)
    for uid, unit in case.units.items():
        lo[uid] = policy.min_index(recipient.role, unit, phase, case.relevant(unit, recipient))
        hi[uid] = policy.max_index(recipient.role, unit)
    return Bounds(lo, hi)
