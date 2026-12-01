# Pre-registration: LLM-judge studies J1, J2, J4 (19 Nov 2026)

No independent PSIRT practitioners were available to the authors. Three
families of large language models therefore act as blinded readers. They
replace neither a practitioner study nor a user study; the paper reports them
as *LLM-simulated readers* and *LLM annotators*. This file is committed
before the first judge run; the packets and the analysis script are fixed by
the hashes below.

## Studies

| Study | Question | Items | Reference |
|---|---|---|---|
| J1 | Which action does a reader take given one notice and one installation description? | 173 (155 + 18 controls) in packets `J1_A1`–`J1_A5`; 61 repeated in `J1_B1` (paraphrased instructions, shuffled letters) | The reader's own answer on the complete case (FULL) for the same context; secondarily the authors' task model D_r(G, k) |
| J2 | What does one status statement assert about one configuration? | 60 (54 + 6 controls) in `J2_A1`; 21 repeated in `J2_B1` | The open-world scope semantics of Section 3 (an omitted qualifier is unconstrained) |
| J4 | Is fact x meaningless or misleading without fact x' of the same statement? | 68 in `J4_A1`; 17 repeated in `J4_B1` | The declared references x -> x' (transitive closure) of the synthetic cases |

J1 renders five strategies for 31 recipient contexts (16 operator recipients
for which CEI releases; for each, the actual context and one context with a
different reference action, chosen with seed 20261119): FULL,
PERMITTED_MAX, CEI, TEMPLATE, STATUS_ONLY. A packet never contains two notices
for the same context. J2 uses the M-B and Gateway-G statements of the
synthetic cases and eight real `fixed` statements from 2023-2026 CISA CSAF
advisories (`j2_corpus_statements.json`), each in the published form and
with its version removed, asked about a listed affected version and an
unlisted later version.

## Families and procedure

- **Claude** (Anthropic): isolated agent instances that receive only the packet
  text and are told not to use tools; model and date recorded in `answers/RUNLOG.md`.
  Claude co-authored parts of the paper and the prototype, so a self-preference
  bias cannot be excluded; results are therefore reported per family.
- **Gemini** (Google) and **ChatGPT** (OpenAI): run by the authors in a fresh chat
  per packet, packet text pasted verbatim with no further instruction; model
  name, date and interface recorded in `answers/RUNLOG.md`.
- Raw outputs are stored unchanged as `answers/<family>_<packet>.json`.
  A packet is re-run only after a technical failure (truncated or invalid
  output), which is logged. No packet is re-run to change a result.

## Decision rules and metrics (fixed)

1. **Gate:** a family is admitted only if it answers at least 90% of the
   control items of J1 and of J2 correctly (variant A). Excluded families are
   reported.
2. **J1 primary metric:** per family and strategy, the share of contexts where
   the answer on the strategy's notice equals the answer on the FULL notice,
   with 95% Wilson intervals. Secondary: agreement with D_r(G, k); number of
   "no action" answers where D_r(G, k) requires an action.
   - H1: CEI agrees with FULL more often than TEMPLATE and STATUS_ONLY
     (exact McNemar test on paired contexts, two-sided, alpha = 0.05).
   - H2: CEI agrees with FULL at most 10 percentage points less often than
     PERMITTED_MAX.
3. **J2:** share of answers that match the scope semantics; for statements
   with an omitted qualifier asked about a configuration outside the
   original qualifier, the share reading the claim as covering it versus
   "no statement".
   - H3: in at least half of these items readers extend the shortened claim
     (support for treating omitted qualifiers as unconstrained).
4. **J4:** agreement with the declared references, Cohen's kappa against them,
   and the list of items where a panel majority disagrees. Disagreements are
   adjudicated by the authors in a separate file; the declared references used
   in Chapter 5 are not changed in response for this submission.
5. **Inter-family agreement:** pairwise Cohen's kappa and Fleiss' kappa on all
   non-control items of variant A. If any of them is below 0.40, the study is
   reported as inconclusive and is not used as support.
6. **Stability:** per family, agreement between variant B and variant A on the
   repeated items.

Analysis: `analyze.py` in this directory.

## Hashes

- Key file (hidden labels, kept outside the repository until all answers are
  collected, then added as `keys.json`): see `packets_manifest.json`,
  field `key_sha256`.
- Packets: SHA-256 per file in `packets_manifest.json`.

## Amendment 1 (19 Nov 2026, after the Claude runs, before any Gemini or ChatGPT run)

The J1 control template "notice about another product" (3 of 18 controls,
expected answer "contact the manufacturer") turned out to be ambiguous: a
reader can defensibly answer "no action needed" because the notice does not
concern its product. All three Claude instances chose "no action", which
fails the 90% gate (15/18). From now on both answers count as correct for this
template. The packets are unchanged. Results are reported under the amended
rule and, for transparency, admission under the original rule is reported
as well (`admitted_under_original_rule`). The decision was taken after seeing
the Claude answers to these three controls and before seeing any other family.

## Amendment 2 (20 Nov 2026, before any Gemini or ChatGPT run; Claude has not seen the packet)

Reason: E4 and J2 used only industrial (ICS) advisories, while the paper
claims software supply chains as well. Added, without changing any existing
packet, key or rule:

- **Packet `J2_C1`** (46 items: 40 + 6 controls), same question, answer
  options and instructions as `J2_A1`. Ten real statements about a
  component inside a product, from the Red Hat and SUSE CSAF VEX documents
  of E4b (CVEs of 2023 or later): per vendor three `fixed` and two
  `not_affected`, each with a listed `affected` sibling of the same
  component in another major release of the same product line, chosen
  deterministically by `make_packet_j2c.py` (seed 20261120); the statements
  are in `j2c_software_statements.json`. Each statement appears as published
  and with its version qualifiers removed (redaction R1: component version
  and product release), asked about the affected sibling release and about a
  release the document does not list for this component. Reference: the
  open-world scope semantics, as for J2.
- **Hidden key** `keys_j2c.json` (SHA-256 in `packets_manifest.json`,
  field `amendment_2.key_sha256`), kept outside the repository like
  `keys.json`.
- **Analysis** (`analyze.py`, section `J2C`): per family, share matching the
  scope semantics and share reading the shortened statement as covering the
  configuration, with Wilson intervals; Cohen's/Fleiss' kappa across
  families. A family's J2C results are reported only if it is admitted
  under the existing gate and answers at least 90% of the six J2C controls.
  J2C does not change the admission of a family or any existing metric. No
  separate stability packet.
- All three families run `J2_C1` once, in the same way as the other
  packets: Claude as an isolated agent instance, Gemini and ChatGPT in a
  fresh chat by the authors.
