# CEI executable prototype

This directory contains the actual Python implementation, executable BPMN/DMN process, input cases, regression tests and evaluation materials. The interactive browser companion is a separate teaching tool.

## Download and install

Download the anonymous artifact as a ZIP and extract it. Open a terminal in the extracted artifact's top-level directory. Python 3.11 is recommended (the version used in CI). Internet access is needed to install dependencies; Git is not required.

**Windows (Command Prompt / CMD)**

```bat
cd prototype
py -3.11 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
```

**Linux / macOS**

```bash
cd prototype
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

If already in this directory, omit `cd prototype`. For updates, download a fresh anonymous ZIP.

## Run the demonstrator

With the environment active, execute:

```bash
python run_core_eval.py
python minimality.py
python -m unittest discover -s tests -v
```

The focused runner exercises G1–G3, F1–F3 and minimum fact count on the running example. The second command enumerates feasible views. The tests include open-world scope checks and downstream adapter regressions.

## Reproduce the evaluation

```bash
python evaluation/run_evaluation.py --out out/synthetic
python evaluation/source_cases/run.py --out out/source.csv
python evaluation/run_blind_external_reference.py --out out/source-reference
python evaluation/llm_judges/verify_j1.py
```

See [evaluation/README.md](evaluation/README.md) for all commands, reader-study analysis, scaling experiments, archived results and interpretation limits. See [corpus/README.md](corpus/README.md) for public-source data and stress tests. Some corpus replays require downloading the cited third-party public datasets.

## Implementation and source map

### Input, selection, output

- **Input:** assessed case `G` (evidence units, dependencies, configuration
  assessments), recipient profile, permissible and obligatory facts
  (`A_r`/`O_r` from DMN), modeled contexts `K_r`, and decision function `D_r`.
- **G1:** permitted and obligated disclosure, including the F1 regression
  against confidential supplier/component details.
- **G2:** identical recipient decisions on selected `V` and full `G` in every
  context the sender cannot rule out: the listed configurations consistent
  with its knowledge plus unlisted installations of the open attribute space;
  F2 removes an action or inspection instruction.
- **G3:** dependencies, source status labels, **scope fidelity** and the
  minimum VEX elements. A released claim may cover only configurations for
  which the complete case supports exactly its label; omitted qualifiers
  range over the open attribute space, including unlisted versions and values
  (`cei/scope.py`). F3 removes an M-B version or condition and is rejected
  even if no counterexample configuration is listed (`tests/test_open_world.py`).
  A released `not_affected` claim carries its justification, an `affected`
  claim an action statement (CISA minimum VEX elements, CSAF VEX tests).
- **Minimality:** select a feasible set of facts without a smaller feasible
  disclosed fact set. The implementation searches ascending fact counts. Each record/detail level
  declares atomic fact keys; `Case.atomic_evidence(view)` expands the selected
  levels into the set of unique (claim, fact) atoms used for the objective.
  Record levels are input packaging, not indivisible evidence atoms.
- **Output:** `RELEASE` with selected evidence view `V*`, `ESCALATE` when no
  feasible view exists or the minimal view would contain no status claim, or
  `NO_RELEASE` for ineligible recipients. The local
  outbox materializes the selected facts and intended recipient.

The executable BPMN process takes **no exchange-format input** and releases
only the abstract evidence view. Each run binds the **supplied recipient
profile** (including any newly confirmed version and policy role); the
recipient list in a case fixture is not a fixed authorization registry.
The recipient-task rules are now declarative case inputs (`taskRules`),
optionally overridden by `recipient.taskRules`. The interpreter recognizes a
restricted, validated condition/action vocabulary; it is not a general-purpose
rule engine and cannot infer arbitrary recipient behavior. Legacy fixtures
without explicit rules retain the documented synthetic default task model. `fmt` in older Python entrypoints is accepted
but ignored to preserve external evaluation scripts. Optional historical
CSAF/CycloneDX adapters are not called by the executable CEI process, are
not constraints, and are not part of the Chapter 3--4 demonstrator.

### Key source files

| Path | Purpose |
|---|---|
| `cases/case01_machine_variants.json` | M-A/M-B/M-C, their assessed and unassessed configurations, policies' recipient attributes |
| `policy/*.dmn` | Eligibility, permission, obligation (role, unit type, phase, relevance) and release marking (TLP) |
| `process/disclosure_process.bpmn` | Executable selection and release orchestration |
| `cei/decision.py` | Modeled contexts and declarative task-rule interpreter for task-decision equivalence |
| `cei/model.py` | Case/recipient task-rule inputs and record-to-atomic-evidence mapping |
| `cei/view_core.py` | Format-independent G3 check |
| `cei/select.py` | Minimality search under G1--G3 |
| `cei/engine.py` | BPMN services and view outbox |
| `run_core_eval.py` | Focused E1--E3 and F1--F3 regression |
| `evaluation/run_evaluation.py` | Chapter 5 synthetic evaluation (all numbers) |
| `tests/test_open_world.py` | Acceptance tests OT01--OT07 (open-world G3, overclaims, MB-4, identifier, CRA phase) |
| `minimality.py` | Exhaustive inclusion-minimality verification |
| `cei/render_csaf.py`, `cei/render_cdx.py`, `schemas/` | Optional downstream exchange-format tooling |

A delivered version is treated as the installed version **only if**
`senderKnowledge.versionConfirmed` is explicitly `true`. Missing confirmation
is equivalent to `false` (fail closed for G2 recipient contexts). For the
synthetic M-A/M-B/M-C examples, intended confirmed versions are explicitly
marked in the fixture. Without confirmation, all modeled versions of the
same family remain possible.
G3 does not depend on listing unassessed configurations: a claim is checked
against the open attribute space. Policies take the disclosure phase as an
input (`phase`, e.g. `actively_exploited` for CRA Art. 14(8) user information)
and every notice must carry the vulnerability identifier.

The full historical runner and tests are retained for downstream adapter
regression, but all CEI selections are now format-independent. Their
CSAF/CycloneDX profile warnings are reported separately from G1--G3.
The CI checks both the focused core and the historical integration tests.

[Return to artifact start page](../index.html).
