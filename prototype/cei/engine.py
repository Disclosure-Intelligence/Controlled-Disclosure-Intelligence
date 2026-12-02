"""Executable disclosure process: BPMN + DMN run by the SpiffWorkflow engine.

process/disclosure_process.bpmn is the main process. Its steps correspond to
Sections 3 and 4 of the paper:

  (0) Check recipient eligibility            DMN  policy/eligibility.dmn
  (1) Determine recipient contexts and
      reference decisions D_r(G,kappa)        service cei_reference     Eq. cei-task
  (2) Determine disclosure bounds per unit    DMN  policy/permission.dmn, policy/obligation.dmn
      (multi-instance subprocess)
  (3) Select minimal evidence view V*          service cei_select        G1--G3
  (4) Recheck evidence view                   service cei_check_notice  G3
  (5) Release V* with its marking to outbox  service cei_release, DMN policy/marking.dmn

Gateways route to the end events "No release" (NO_RELEASE), "Escalated"
(ESCALATE, via a PSIRT review task) and "Notice released" (RELEASE).

The engine evaluates the DMN tables itself; the service tasks call the
functions in cei.select. This module only binds them to the engine and
records which BPMN elements a run passed (the trace).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from SpiffWorkflow.bpmn import BpmnWorkflow
from SpiffWorkflow.bpmn.script_engine import PythonScriptEngine, TaskDataEnvironment
from SpiffWorkflow.spiff.parser import VALIDATOR, SpiffBpmnParser
from SpiffWorkflow.util.task import TaskState

from .model import Case, Recipient, load_policy
from .select import bound_conflicts, bounds_from_levels, check_notice, reference_step, select_view

ROOT = Path(__file__).resolve().parent.parent
PROCESS_FILE = ROOT / "process" / "disclosure_process.bpmn"
POLICY_DIR = ROOT / "policy"
PROCESS_ID = "cei_disclosure"

END_EVENTS = {"end_released": "RELEASE", "end_no_release": "NO_RELEASE", "end_escalated": "ESCALATE"}


@dataclass
class Run:
    """Result of one CDI selection instance for one recipient."""
    outcome: str                 # RELEASE | ESCALATE | NO_RELEASE
    view: dict | None
    reason: str = ""
    n_facts: int = 0
    candidates: int = 0
    notice: dict | None = None
    marking: str | None = None   # release marking (TLP) from policy/marking.dmn
    trace: list = field(default_factory=list)   # BPMN element ids in execution order
    data: dict = field(default_factory=dict)    # process data at the end event


class Services(TaskDataEnvironment):
    """Script environment of the engine: service-task operators and the
    gateway helper ``bound_conflicts``. Every operator receives its inputs as
    parameters declared in the BPMN and returns JSON."""

    def __init__(self, policy_dir: str | Path = POLICY_DIR):
        super().__init__({"bound_conflicts": self.bound_conflicts})
        self.policy = load_policy(policy_dir)      # marking table for the release step
        self.cases: dict = {}
        self.recipients: dict = {}  # the actual authorized recipient profile for this run
        self.oracles: dict = {}
        self.outbox: list = []

    def register(self, case: Case, recipient: Recipient) -> None:
        """Bind the exact supplied profile, not a stale profile in the case fixture.

        In particular, post-delivery version confirmations and recipient-task
        attributes may differ between requests for the same case and ID.
        """
        self.cases[case.id] = case
        self.recipients[(case.id, recipient.id)] = recipient

    def _ctx(self, case_id: str, recipient_id: str) -> tuple:
        case = self.cases[case_id]
        return case, self.recipients[(case_id, recipient_id)]

    # gateway helper ------------------------------------------------------
    def bound_conflicts(self, case_id: str, unit_bounds: dict) -> list:
        case = self.cases[case_id]
        b = bounds_from_levels(case, {u: v["a_x"] for u, v in unit_bounds.items()},
                               {u: v["o_x"] for u, v in unit_bounds.items()})
        return bound_conflicts(case, b)

    # service tasks -------------------------------------------------------
    def call_service(self, context, operation_name, operation_params):
        params = {k: v["value"] for k, v in operation_params.items()}
        return json.dumps(getattr(self, operation_name)(**params))

    def cei_reference(self, case_id, recipient_id):
        """Step (2)."""
        case, recipient = self._ctx(case_id, recipient_id)
        oracle, reason = reference_step(case, recipient, None)
        self.oracles[(case_id, recipient_id)] = oracle
        return {"contexts": len(oracle.states), "decisions": sorted(set(map(str, oracle.reference))),
                "determined": not reason, "reason": reason}

    def cei_select(self, case_id, recipient_id, unit_bounds):
        """Step (4)."""
        case, recipient = self._ctx(case_id, recipient_id)
        b = bounds_from_levels(case, {u: v["a_x"] for u, v in unit_bounds.items()},
                               {u: v["o_x"] for u, v in unit_bounds.items()})
        sel = select_view(case, recipient, None, b, oracle=self.oracles.get((case_id, recipient_id)))
        released = sorted(f"{u}:{case.units[u].levels[k - 1].name}" for u, k in (sel.view or {}).items() if k)
        return {"found": sel.outcome == "RELEASE", "view": sel.view, "n_facts": sel.n_facts,
                "candidates": sel.candidates, "released": released, "reason": sel.reason}

    def cei_check_notice(self, case_id, recipient_id, view):
        """Recheck G3 directly on the evidence view (legacy service name)."""
        case, _ = self._ctx(case_id, recipient_id)
        view_data, problems = check_notice(case, {u: int(k) for u, k in view.items()}, None, recipient_id)
        return {"valid": not problems, "problems": problems, "notice": view_data}

    def cei_release(self, case_id, recipient_id, notice, role):
        """Step (5): evaluate the release marking (DMN 'marking') for the
        recipient's role and materialize precisely the verified selected units."""
        case = self.cases[case_id]
        marking = self.policy.marking(role)
        facts = [
            {"type": case.units[uid].type, "value": case.units[uid].level(level).value}
            for uid, level in notice.items() if level > 0
        ]
        self.outbox.append({"recipient": recipient_id, "marking": marking, "facts": facts})
        return {"released": True, "marking": marking}


class DisclosureProcess:
    """Parsed BPMN process and DMN decisions, ready to run instances."""

    def __init__(self, bpmn: str | Path = PROCESS_FILE, policy_dir: str | Path = POLICY_DIR,
                 validate_xml: bool = True):
        parser = SpiffBpmnParser(validator=VALIDATOR if validate_xml else None)
        parser.add_bpmn_file(str(bpmn))
        parser.add_dmn_files([str(p) for p in sorted(Path(policy_dir).glob("*.dmn"))])
        self.spec = parser.get_spec(PROCESS_ID)
        self.subprocess_specs = parser.get_subprocess_specs(PROCESS_ID)
        self.policy_dir = Path(policy_dir)

    def run(self, case: Case, recipient: Recipient, fmt: str | None = None, services: Services | None = None) -> Run:
        """Run the abstract CDI process; fmt is ignored for API compatibility."""
        services = services or Services(self.policy_dir)
        services.register(case, recipient)
        wf = BpmnWorkflow(self.spec, self.subprocess_specs, script_engine=PythonScriptEngine(environment=services))
        start = wf.get_tasks(state=TaskState.READY)[0]
        start.data.update({"case_id": case.id, "recipient_id": recipient.id, "role": recipient.role,
                           "phase": case.phase_for(recipient),
                           "units": {u: {"id": u, "type": unit.type, "relevant": case.relevant(unit, recipient)}
                                     for u, unit in case.units.items()}})
        trace: list = []

        def did_complete(task):
            # top-level elements only; the instances of the multi-instance
            # subprocess (one per evidence unit) are recorded once
            bpmn_id = task.task_spec.bpmn_id
            if bpmn_id and task.workflow is wf and (not trace or trace[-1] != bpmn_id):
                trace.append(bpmn_id)

        while not wf.is_completed():
            wf.do_engine_steps(did_complete_task=did_complete)
            manual = wf.get_tasks(state=TaskState.READY, manual=True)
            if not manual and not wf.is_completed():
                raise RuntimeError(f"process stalled after {trace}")
            for task in manual:          # the PSIRT review: a person would act here
                task.run()
                trace.append(task.task_spec.bpmn_id)
        end = [t for t in wf.get_tasks(state=TaskState.COMPLETED) if t.task_spec.bpmn_id in END_EVENTS]
        if len(end) != 1:
            raise RuntimeError(f"expected one end event, got {[t.task_spec.bpmn_id for t in end]}")
        end_task = end[0]
        if end_task.task_spec.bpmn_id not in trace:
            trace.append(end_task.task_spec.bpmn_id)
        data = dict(end_task.data)
        outcome = END_EVENTS[end_task.task_spec.bpmn_id]
        run = Run(outcome, None, _reason(outcome, trace, data, services), trace=trace, data=data)
        if outcome == "RELEASE":
            sel = data["selection"]
            run.view = {u: int(k) for u, k in sel["view"].items()}
            run.n_facts, run.candidates = sel["n_facts"], sel["candidates"]
            run.notice = data["notice_check"]["notice"]
            run.marking = data["release"]["marking"]
        return run


def _reason(outcome: str, trace: list, data: dict, services: Services) -> str:
    """Why the run ended where it did; same wording as cei.select.select."""
    if outcome == "NO_RELEASE":
        return "recipient not eligible"
    if outcome == "RELEASE":
        return ""
    gateway = [g for g in trace if g in ("gw_reference", "gw_bounds", "gw_view", "gw_notice")][-1]
    if gateway == "gw_reference":
        return data["reference"]["reason"]
    if gateway == "gw_bounds":
        return "obligation exceeds permission: " + ", ".join(
            services.bound_conflicts(data["case_id"], data["unit_bounds"]))
    if gateway == "gw_view":
        return data["selection"]["reason"]
    return "notice failed the release check: " + "; ".join(data["notice_check"]["problems"])
