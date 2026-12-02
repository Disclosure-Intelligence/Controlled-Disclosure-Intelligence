# Public-source comparison

Run from `prototype/` after installing its requirements:

```sh
python evaluation/source_cases/run.py --out evaluation/source_cases/results.csv
```

The output has one row per request and strategy for CDI and the fixed qualifier-preserving template. It retains abstentions, the full-model decision, declared facts, rendered-consumer action and unsupported claims. An empty cell means unscored or unavailable; zero facts are never assigned to an escalation when comparing costs. The unit of comparison is a request, and paired fact counts include only jointly released requests.

## Known source cases

The legacy source bundle and its SHA-256 checks are reused. The case's already recorded CVE is added as a selectable, obligatory unit to both methods. The role and rights come from the same demonstrator operator policy. Neither rights nor maintenance windows are claims about the publisher's customers.

- MRSA-2022-0801 v1.11, pp. 1–2. The source links the SW 3-3 assembly to PRP/HSR orders, gives the affected HiOS boundary and recommended update, and describes temporary mitigations. The existing modeled claim uses installation of that assembly as its condition and one CVE and one representative mitigation from the multi-CVE disclosure. RV03–RV05 have confirmed assembly, PRP mode and version. RV03 can update immediately; RV04 cannot; RV05 has the corrected release. RV06 has unconfirmed assembly and version. It is retained; the reference multi-step verification task cannot be reduced to a single code in the task vocabulary. The stored action labels are author-normalized, not evidence about actual people. [Primary source](https://www.reinhausen.com/fileadmin/images/portfolio/transformer-digitalization/cert/advisories/security_advisory_mrsa-2022-0801_-_sw_3-3_-_v1.11.pdf)
- MRSA-2024-0401 v1.1, pp. 1–2. RV07–08 run both with the archived structured fields and with one added reason on each claim. The published advisory says the affected software is absent in its products and that no update is required. We encode this as `vulnerable_code_not_present`; the conclusion was captured in the legacy note, but the typed claim-bound justification was missing. The source, recipient permissions, installed product, decision rules and other fields are the same in both runs. [Primary source](https://www.reinhausen.com/fileadmin/images/portfolio/transformer-digitalization/cert/advisories/security_advisory_mrsa-2024-0401_xz_-_v1.1.pdf)

## Six previously unmodelled claim projections

**Sampling.** The rule was fixed in the work log before inspecting the selected documents or strategy outcomes. This is a retrospective sample, not a publicly pre-registered experiment. Use the `year == 2025` rows in the archived `corpus/advisories_cisa_ot.csv` inventory at CISA commit `773131a0fb11aa4ee71d03980725932ababa47e9`. Exclude the earlier named ICS reading-packet sources in `llm_judges/j2_corpus_statements.json`. Sort advisory IDs by the SHA-256 of the exact UTF-8 string `cei-source-holdout-v1|` followed by the upper-case ID; take the first six without replacement. Select each document's lexicographically first CVE and that CVE's first lexicographic `known_affected` product ID. Missing or unsupported claims would be retained as unscorable. The six selected documents all had an eligible product ID and a simple upper version bound. This sample is new to the end-to-end selection exercise; it overlaps the publisher corpus used for descriptive measurements. It cannot validate the overall frequency of the failure mode.

**Source interpretation.** `cisa_sample.json` records one author-coded projection per selected document, the Git blob ID, product-tree path, product identifier, CVE, range, published actions, model-to-source detail and action anchors. Remediation indices are zero-based *after* filtering to records that explicitly name the selected product ID. The prose determines whether a vendor fix or interim action exists: an update described in a CSAF `mitigation` remains an update. Duplicate fixed-release entries are counted once. Conditional procedures are kept together as one hand-authored action unit; standalone hardening advice and support links are not classified as vulnerability-specific substitute actions. Generic housekeeping is not used to invent an answer where the source specifies no fallback. These decisions and the hypothetical installed versions are visible in the input. Coding is an interpretive step, not an independent oracle for the action model or real customer behavior.

**Requests.** Use the ordinary operator policy and a confirmed product/version in the selected affected range, once with an open and once with a closed maintenance window; knowledge of both is supplied to the sender. The source anchor for an open window is the published fix, for a closed window an explicit interim alternative; explicit publisher-managed resolution yields `no_action` in both. A missing fallback leaves the closed-window source anchor blank. Each resulting product/CVE projection contains the original version scope and source-grounded actions. It omits all other CVEs, products, and background. Fact totals count declared identifiers, product, range, status and action units; they quantify this projection rather than the size or sensitivity of the publisher's complete advisory.

**Reproducibility.** Offline reproduction uses the recorded source fields. Optionally compare the selected source blocks against a byte-preserving checkout of the pinned public archive:

```sh
python evaluation/source_cases/run.py --verify-csaf /path/to/CSAF
```

The optional check verifies the file hash, the CVE and product selection, the full source product path and the cited remediation positions. Primary JSON files are available under [the frozen CISA directory](https://github.com/cisagov/CSAF/tree/773131a0fb11aa4ee71d03980725932ababa47e9/csaf_files/OT/white/2025).
