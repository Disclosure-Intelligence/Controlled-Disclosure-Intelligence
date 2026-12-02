# Source-grounded, blinded reference evaluation

The blinded reference comparison is separate from CDI's decision model.
The references were collected against an earlier selector snapshot; the replay uses the current implementation and records its commit. With open-world G3 and the minimum VEX elements (19 Nov 2026), RV01–RV06 are released and RV07/RV08 escalate because their archived structured inputs state `not_affected` without an impact statement. The evaluation tools and the evaluation section were added after reference collection.

## Inputs and provenance

- `public_source_reference_bundle.b64` contains a gzip-compressed UTF-8 JSON
  object with the three assessed source-case fixtures from the independently
  archived dataset v1.1 and eight *normalized* source/status/action anchors.
  It also contains SHA-256 hashes for the original case JSON files and the
  uploaded Gemini Phase-A CSV and Claude Phase-A ZIP.
- The raw judge submissions, the two other blinded closure/policy review ZIPs,
  and the original manufacturer PDFs belong to the separate evaluation
  archive. They were **not** overwritten or modified by this runner. The
  normalized anchors are an author-coded interpretation of the reviewers'
  free-text answers and are **not** a replacement for their raw evidence.
- The bundle's uncompressed SHA-256 is
  `35256102051e6f4cf922800fc800d6f217b61c1ab97107d370ba617b8cc4ecfa`.
- Manufacturer advisories: Krones KSA-2022-1, Reinhausen MRSA-2022-0801
  v1.11, Reinhausen MRSA-2024-0401 v1.1.

## Scenario alignment (before CDI run)

The original authored cases were not exact matches for the reviewers'
recipient contexts. The runner copies each source case to a temporary file
and adjusts *only confirmed sender knowledge*:
- RV01 and RV02: S7-1500 PLC is explicitly confirmed, while RV02's
  software release is not.
- RV03–RV05: SW 3-3 and PRP mode are confirmed as installed; each scenario
  retains its given version and update feasibility.
- RV06: both SW 3-3 installation and HiOS version are unknown.
- RV07 and RV08: unchanged advisory-scope assumptions.

The original case JSON, judge annotations, and selector are kept unchanged.
The normalized source status is compared with the assessments possible within
the newly aligned `K_r`. **This does not assess whether each released view
is semantically sufficient in the world.** Selected views are checked with
the implementation's internal G1–G3 and exhaustive enumeration.

## Run

From `prototype/` (after installing `requirements.txt`):

```bash
python evaluation/run_blind_external_reference.py --out /tmp/cei-source-judge-eval
```

The output directory contains `cei_vs_blind_references.csv` and `summary.json`.

## Interpretation

- External status match is comparison with **the author's G assessment model**,
  not a blind review of the completed CDI view.
- Six source-grounded actions have a directly comparable high-level CDI task
  action. RV02 and RV06 require the separate two-step task of checking
  installed version/assembly and are **unscored**, not treated as successes.
- Action anchors were constructed after inspecting the blinded annotations,
  so the exact-match percentage is exploratory and *not* an independently
  preregistered precision/recall or F1 score.
- G1/G2/G3/Minimality correctness is conditional on author-defined policies,
  context semantics, prerequisites and fact-key annotations. Thus the
  technical checks are not independent external validation.
- CRA/supplier-contract applicability and TLP redistribution rules are
  normative *conditions*, not automatically established permissions for the
  hypothetical operators. The separate closure/policy judge disagreements
  require transparent, source-grounded adjudication.

## Fact-to-output limitation

The abstract outbox contains exactly the chosen record-level values.
Counted facts are author-declared `(claim, fact_key)` atoms, so correctness
of *semantic* decomposition of free text or nested structured objects is
not proved. CSAF/CycloneDX serializations add format metadata and are not
covered by the abstract-view minimality guarantee. See the source-to-output audit and the paper's discussion of field-level and inference privacy.

## Closure and policy adjudication (diagnostic, not model retraining)

The two original blind judges disagreed on 16 of 38 directly shared initial-fact
closure pairs. `closure_source_adjudication.csv` records a third, transparently
authored interpretation of those 16 differences; the result is ten
context-dependent prerequisites, five helpful-but-unnecessary standalone
prerequisites, and one separate, non-required mitigation option.
These are **not revised Gemini/Claude labels**, and should not be collapsed
into an apparent post-hoc agreement rate. Unshared pairs and Gemini's
incomplete Q10/Q11 remain outside this denominator.

`policy_source_adjudication.csv` records the four disputed conditions
(P02 CRA Art.15 effective date, P03 "where necessary" user mitigation,
P06 actual component changes versus new software, and P09 AMBER client
relationship). The adjudication is an interpretive source check, not a
professional legal opinion and not proof of real customer entitlements.

Both reports retain the distinction between structural closure, contextual
task-decision relevance and alternative actions; none automatically changes
CDI's existing dependency graph or DMN policy. If any conclusion is used to
revise the underlying inputs, those cases become development samples and must
not be reported again as untouched hold-out evidence.

## Synthetic evaluation (Section 6)

`run_evaluation.py` runs every strategy (FULL, PERMITTED_MAX, STATUS_ONLY,
TEMPLATE, QUALIFIED_TEMPLATE, CHECKLIST_LOCAL, CEI_CHECKLIST, CEI_NO_SOUND, CEI_CLOSED_G3, CEI)
on every synthetic request. It writes the synthetic, same-request, and timing
results to `summary.json`:

- per-strategy releases, facts, wrong decisions (independent consumer against
  the annotated expected decisions), unfaithful statements split into
  understated / overstated / relabelled / unassessed coverage (independent
  consumer-side open-world check), VEX profile problems and permission
  violations; CSAF cross-section only, since selection is format-independent;
- `matched_strategies.csv`: release, escalation and ineligibility over all requests;
  on each comparator's jointly released requests, atomic facts, wrong and graded
  decisions, and unfaithful statements. Requests released by only one strategy
  are identified explicitly. `paired.csv` supplies record and fact counts by request;
- QUALIFIED_TEMPLATE copies the source identity, version, full conditions, status,
  base-level actions and VEX justification for each claim intersecting the request
  target. It includes obligations and prerequisites, provides allowed component
  information to partners, and escalates if the published qualifying fields or
  actions cannot be retained under the same permissions. It never searches over
  subsets or evaluates a decision model to select its output;
- a per-request manifest (contexts with and without unlisted installations,
  outcome, facts, candidate views, selection time), tie counts at the optimum,
  and how often the decision under the permitted maximum differs from the
  decision under the complete case (choice of the reference decision).

This is a synthetic experiment, not external validation. To reproduce:

```bash
python evaluation/run_evaluation.py --out /tmp/cei-evaluation
```

The archived results are included in `evaluation/results/`.

`operator_contexts.csv` checks each released operator view across all modeled
contexts against the full-evidence action. This is a separate test of the
supplied task rules. The consumer's scored decision is for the annotated
actual installation of one request. `matched_strategies.csv` reports joint
context denominators, guarded comparisons of shared releases, and how often
CDI releases fewer, the same number, or more facts. It also compares the actual atom sets per joint release (proper subset, equality, proper superset or incomparable), using the same claim-bound atomic identifiers as the selector.

The E5 scaling sweep uses 13 settings, five seeds and two knowledge conditions.
From `prototype/`, run `python evaluation/scaling.py --out out_scaling` on POSIX
or `python evaluation/scaling_windows.py --out out_scaling` on Windows. Both use
the same generator, selector, output schema and aggregation. The Windows parent
enforces the wall-clock deadline on the worker after it reports case metadata.
The paper reports the observed maximum over five seeds (the archived
`ms_p95` column is the maximum at that sample size). The recorded run used
Windows, CPython 3.12 and OR-Tools 9.15 on an i7-1355U. Wall times may vary.

The frozen J1 items, hidden-label keys and model answers are preserved. To
check the revised selector against the 31 archived CDI notices and to recreate
the descriptive per-case and per-profile breakdown (from `prototype/`):

```bash
python evaluation/llm_judges/verify_j1.py
python evaluation/llm_judges/analyze.py --keys evaluation/llm_judges/keys.json --keys2 evaluation/llm_judges/keys_j2c.json --answers evaluation/llm_judges/answers --out evaluation/llm_judges/results
```

## Naming and reproducibility

CDI is the name used in the paper. The software package `cei`, executable identifiers, and archived strategy labels (`CEI`, `CEI_CHECKLIST`, `CEI_NO_SOUND`, `CEI_CLOSED_G3`) retain their original names. Frozen reader packets, hidden keys, reference data and recorded results are unchanged.
