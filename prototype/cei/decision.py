"""Sender-side task evaluator D_tau and task sufficiency (Eqs. cei-reference, cei-task).

The sender does not know a recipient's context K_r exactly. It knows what
``Recipient.sender_knowledge`` explicitly confirms (e.g. product family and version) and
considers every *recipient context* consistent with it (the set
calligraphic K_r in the paper):

    a configuration of the case that matches the sender's knowledge,
    x the subset of that configuration's attributes the recipient knows,
    x whether the recipient can install a fix now.

Fields given explicitly in ``sender_knowledge`` (``attrs``, ``knownAttrs``,
``canPatchNow``) fix the corresponding dimension.

A view V is task-sufficient iff D_r(V,kappa) = D_r(G,kappa) for every
modeled kappa in K_r. Both decisions are evaluated directly on selected
evidence, independently of downstream exchange-format serialization.

Decision rules (operators):
  * a statement applies if family, version/range match and every stated
    condition is known and matches; it may apply ('unknown') if a stated
    condition concerns an attribute the recipient does not know;
  * an applicable 'affected' statement -> apply_fix if a fix is offered and the
    recipient can patch now, else apply_mitigation if an interim measure is
    offered, else 'insufficient';
  * otherwise, a possibly applicable 'under_investigation' statement or a
    possibly applicable 'affected' statement -> inspect_setting if it carries
    an action, else contact_manufacturer;
  * otherwise an applicable 'not_affected'/'fixed' statement -> no_action;
  * otherwise contact_manufacturer.
Maintenance partners: check_component if an affected or under-investigation
product names a versioned component, else 'insufficient'. Authorities: no decision is
modeled ('n/a'); their disclosure is driven by obligations.
"""
from __future__ import annotations

import itertools

from .model import Case, Recipient, View
from .render import render
from .content import BUNDLE_TYPES, collect
from .scope import in_range, version_memberships

INSUFFICIENT = "insufficient"


def unmodeled_configurations(case: Case, sk: dict) -> list:
    """Installations consistent with the sender's knowledge that the case does not list.

    The attribute space is open: every attribute may take a value that is
    not listed (scope.OTHER), and listed values may combine in ways that were
    never assessed. Versions include the confirmed version, or the listed
    versions and a representative for every distinct range-membership pattern.
    """
    from .scope import OTHER, _domains, supports
    family = sk.get("family")
    if family is None:
        return []
    boxes = [b for bs in supports(case).values() for b in bs]
    # A lower record level may itself encode a version predicate.
    for unit in case.units.values():
        for level in unit.levels:
            if unit.type == "product_identity":
                boxes.append(level.value)
            elif unit.type in BUNDLE_TYPES and level.value.get("identity"):
                boxes.append(level.value["identity"])
    versions, values, closed = _domains(case, family, {"family": family}, boxes)
    memberships = {}
    if sk.get("versionConfirmed") and "version" in sk:
        versions = {sk["version"]}
    else:                                   # open version space
        ranges = {b["range"] for b in boxes if b.get("family") == family and b.get("range")}
        memberships = version_memberships(ranges)
        versions.update(memberships)
    names = sorted(values)
    if any(closed.get(a) and v not in values[a] for a, v in sk.get("attrs", {}).items()):
        return []
    dims = [[sk["attrs"][a]] if a in sk.get("attrs", {})
            else sorted(values[a]) + ([] if closed.get(a) else [OTHER]) for a in names]
    listed = {(c["family"], c["version"], tuple(c.get("attrs", {}).get(a, OTHER) for a in names))
              for c in case.configurations}
    out = []
    for v in sorted(versions):
        for combo in itertools.product(*dims) if dims else [()]:
            if (family, v, combo) in listed:
                continue
            out.append({"id": f"unmodeled:{family}:{v}:" + ",".join(f"{a}={x}" for a, x in zip(names, combo)),
                        "family": family, "version": v, "attrs": dict(zip(names, combo)), "unmodeled": True})
            if v in memberships:
                out[-1]["range_memberships"] = memberships[v]
    return out


def recipient_contexts(case: Case, recipient: Recipient, open_world: bool = True) -> list:
    """K_r: modeled configurations consistent with the sender's knowledge and,
    with ``open_world``, the unlisted installations the sender cannot rule out."""
    if recipient.kind != "operator":
        return [None]
    sk = recipient.sender_knowledge
    configs = [c for c in case.configurations
               if c["family"] == sk.get("family")
               and ("version" not in sk or not sk.get("versionConfirmed", False)
                     or c["version"] == sk["version"])
               and all(c.get("attrs", {}).get(k) == v for k, v in sk.get("attrs", {}).items())]
    if open_world and any(c["family"] == sk.get("family") for c in case.configurations):
        configs = configs + unmodeled_configurations(case, sk)
    patch_options = [bool(sk["canPatchNow"])] if "canPatchNow" in sk else [False, True]
    states = []
    for cfg in configs:
        attrs = sorted(cfg.get("attrs", {}))
        if "knownAttrs" in sk:
            known_options = [tuple(sorted(sk["knownAttrs"]))]
        else:
            known_options = [k for n in range(len(attrs) + 1) for k in itertools.combinations(attrs, n)]
        for known in known_options:
            for patch in patch_options:
                states.append({"config": cfg, "known": frozenset(known), "canPatchNow": patch})
    return states


def _version_matches(scope: dict, cfg: dict) -> bool:
    version = cfg["version"]
    if "version" in scope:
        return "range_memberships" not in cfg and scope["version"] == version
    if "range" not in scope:
        return True
    if "range_memberships" in cfg:
        return scope["range"] in cfg["range_memberships"]
    if isinstance(version, str) and version.startswith("⊥"):
        # Legacy serialized witness from a single-range case.
        return version == f"⊥in:{scope['range']}" or scope["range"] == "vers:generic/*"
    return in_range(version, scope["range"])


class RecipientTarget:
    """Test whether a released claim applies to any installation in the request."""

    def __init__(self, case: Case, recipient: Recipient, states: list | None = None):
        self.case = case
        self.family = recipient.sender_knowledge.get("family")
        self.configurations = None
        self._cache = {}
        if recipient.kind == "operator":
            if states is None:
                states = recipient_contexts(case, recipient)
            self.configurations = tuple({s["config"]["id"]: s["config"] for s in states}.values())

    def intersects(self, scope: dict) -> bool:
        if self.family is not None and scope.get("family") != self.family:
            return False
        # The demonstrator assigns a product family to a partner or the
        # whole case to an authority; neither role models a local installation.
        if self.configurations is None:
            return True
        attrs = tuple(sorted(scope.get("attrs", {}).items()))
        key = (scope.get("family"), scope.get("version"), scope.get("range"), attrs)
        if key not in self._cache:
            self._cache[key] = any(
                cfg["family"] == scope.get("family") and _version_matches(scope, cfg)
                and all(cfg.get("attrs", {}).get(a) == v for a, v in attrs)
                for cfg in self.configurations)
        return self._cache[key]

    def relevant_claims(self, view: View) -> set:
        return {c.claim for c in collect(self.case, view).claims
                if c.status is not None and c.identity
                and self.intersects({**c.identity, "attrs": c.attrs})}


def _applies(scope: dict, state: dict) -> str:
    cfg = state["config"]
    if scope.get("family") != cfg["family"] or not _version_matches(scope, cfg):
        return "no"
    unknown = False
    for key, value in scope.get("attrs", {}).items():
        if key not in state["known"]:
            unknown = True
        elif cfg.get("attrs", {}).get(key) != value:
            return "no"
    return "unknown" if unknown else "yes"


DEFAULT_TASK_RULES = {
    "operator": [
        {
            "when": "affected_applicable",
            "patch": True,
            "remediation": [
                "vendor_fix"
            ],
            "action": "apply_fix"
        },
        {
            "when": "affected_applicable",
            "remediation": [
                "workaround",
                "mitigation"
            ],
            "action": "apply_mitigation"
        },
        {
            "when": "affected_applicable",
            "action": "insufficient"
        },
        {
            "when": "pending_possible",
            "remediation": [
                "*"
            ],
            "action": "inspect_setting"
        },
        {
            "when": "pending_possible",
            "action": "contact_manufacturer"
        },
        {
            "when": "negative_applicable",
            "action": "no_action"
        },
        {
            "when": "always",
            "action": "contact_manufacturer"
        }
    ],
    "partner": [
        {
            "when": "concerned_versioned_component",
            "action": "check_component"
        },
        {
            "when": "always",
            "action": "insufficient"
        }
    ],
    "authority": [
        {
            "when": "always",
            "action": "n/a"
        }
    ]
}

VALID_CONDITIONS = {"affected_applicable", "pending_possible", "negative_applicable", "concerned_versioned_component", "always"}
VALID_ACTIONS = {"apply_fix", "apply_mitigation", "insufficient", "inspect_setting", "contact_manufacturer", "no_action", "check_component", "n/a"}

def validate_task_rules(rules):
    if not isinstance(rules, dict) or not rules:
        raise ValueError("task rules must be a nonempty mapping")
    for kind, entries in rules.items():
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"missing task rules for {kind}")
        for rule in entries:
            if not isinstance(rule, dict) or set(rule) - {"when", "patch", "remediation", "action"}:
                raise ValueError(f"unsupported task rule: {rule!r}")
            if rule.get("when") not in VALID_CONDITIONS or rule.get("action") not in VALID_ACTIONS:
                raise ValueError(f"unsupported task condition/action: {rule!r}")
            if "patch" in rule and not isinstance(rule["patch"], bool):
                raise ValueError("patch must be boolean")
            if "remediation" in rule and (not isinstance(rule["remediation"], list) or
                                          not all(isinstance(x, str) for x in rule["remediation"])):
                raise ValueError("remediation must be a list of category strings")
        if entries[-1]["when"] != "always":
            raise ValueError(f"task model for {kind} requires a fallback")
    return rules


def _task_action(kind, rules, claims, components, state):
    if kind not in rules:
        raise ValueError(f"missing task model for recipient kind {kind!r}")
    judged = [(c, _applies(c["scope"], state)) for c in claims
              if state is not None and c["scope"] is not None]
    applicable = [c for c, a in judged if c["status"] == "affected" and a == "yes"]
    pending = [c for c, a in judged
               if (c["status"] == "under_investigation" and a in ("yes", "unknown"))
               or (c["status"] == "affected" and a == "unknown")]
    negative = [c for c, a in judged if c["status"] in ("not_affected", "fixed") and a == "yes"]
    concerned = {c["ref"] for c in claims if c["status"] in ("affected", "under_investigation")}
    flags = {
        "affected_applicable": bool(applicable),
        "pending_possible": bool(pending),
        "negative_applicable": bool(negative),
        "concerned_versioned_component": any(c["parent"] in concerned and c.get("version") for c in components),
        "always": True,
    }
    for rule in rules[kind]:
        condition = rule["when"]
        if not flags[condition]:
            continue
        if "patch" in rule and (state is None or state["canPatchNow"] != rule["patch"]):
            continue
        if "remediation" in rule:
            relevant = pending if condition == "pending_possible" else applicable
            categories = {r["category"] for c in relevant for r in c["remediations"]}
            if not (categories if "*" in rule["remediation"] else categories.intersection(rule["remediation"])):
                continue
        return rule["action"]
    raise ValueError(f"no task rule matched {kind!r}")


def _operator(claims, state, rules=None):
    return _task_action("operator", rules or DEFAULT_TASK_RULES, claims, [], state)


def _partner(claims, components, rules=None):
    return _task_action("partner", rules or DEFAULT_TASK_RULES, claims, components, None)


def decide(doc: dict, fmt: str, recipient: Recipient, states: list,
           case: Case | None = None) -> tuple:
    """Legacy document-based adapter; use the same task rules as the core.

    The sender's format-independent path is canonical_decisions().  The
    independent consumer evaluator must remain separate and must not import
    this function as its reference oracle.  Without a case argument the
    adapter uses a recipient override or the documented synthetic default.
    """
    from .validate import read  # local import avoids a cycle
    claims, _, _, components = read(doc, fmt)
    rules = recipient.task_rules or (case.task_rules if case else None) or DEFAULT_TASK_RULES
    validate_task_rules(rules)
    return tuple(_task_action(recipient.kind, rules, claims, components, state) for state in states)


def canonical_decisions(case: Case, recipient: Recipient, states: list,
                        view: View | None = None) -> tuple:
    """D_tau(G_s, kappa): evaluate the complete assessed evidence without formatting it.

    Rendering into CSAF or CycloneDX is deliberately absent on this path.
    This prevents a lossy output adapter from redefining the reference decision.
    """
    selected = view if view is not None else {uid: len(unit.levels) for uid, unit in case.units.items()}
    content = collect(case, selected)
    claims, components = [], []
    for cc in content.claims:
        if cc.status is None or cc.identity is None:
            continue
        ref = f"CEI-{cc.claim}"
        claims.append({"ref": ref, "scope": {**cc.identity, "attrs": dict(cc.attrs)},
                       "status": cc.status, "remediations": list(cc.remediations)})
        if cc.component is not None:
            components.append({"parent": ref, "name": cc.component["name"],
                               "version": cc.component.get("version")})
    rules = recipient.task_rules or case.task_rules or DEFAULT_TASK_RULES
    validate_task_rules(rules)
    return tuple(_task_action(recipient.kind, rules, claims, components, state) for state in states)


class Oracle:
    """Caches reference decisions and compares selected evidence views."""

    def __init__(self, case: Case, recipient: Recipient, fmt: str, open_world: bool = True):
        self.case, self.recipient, self.fmt = case, recipient, fmt
        self.states = recipient_contexts(case, recipient, open_world)
        self.reference = canonical_decisions(case, recipient, self.states)
        self._memo = {}

    @property
    def insufficient(self) -> bool:
        return INSUFFICIENT in self.reference

    def equivalent(self, view: View) -> bool:
        key = tuple(sorted(view.items()))
        if key not in self._memo:
            got = canonical_decisions(self.case, self.recipient, self.states, view)
            self._memo[key] = got == self.reference
        return self._memo[key]
