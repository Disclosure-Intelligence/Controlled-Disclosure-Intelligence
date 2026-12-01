# How common are the situations CEI addresses? Public ICS/OT advisories

`analyze_csaf_corpus.py` measures, on public CSAF 2.0 advisories, how often
an advisory contains claims whose meaning depends on scope, addresses several
products at once, or leaves an affected product without an installable fix.
These are the situations in which "forward the fix" is not enough and a
reduced notice can change a recipient's decision.

## Data

CISA's public CSAF repository (`https://github.com/cisagov/CSAF`),
`csaf_files/OT/white`, commit `773131a0` (13 Oct 2026): 3,960 ICS/OT
advisories from 2010 to 2026, all published by CISA (including advisories
republished from vendors). Reproduce with

```sh
git clone --depth 1 --filter=blob:none --sparse https://github.com/cisagov/CSAF
cd CSAF && git sparse-checkout set --no-cone '/csaf_files/OT/white/**/*.json'
python analyze_csaf_corpus.py CSAF/csaf_files/OT/white out
```

`summary_cisa_ot.md` and `advisories_cisa_ot.csv` (one row per advisory) are
the outputs for that commit.

## Results (2023 to 2026, n = 1,724)

| Feature | Share of advisories |
|---|---|
| Affected versions given as ranges | 87.5% |
| Two or more products in one advisory | 52.9% |
| At least one affected product without an installable fix | 39.1% |
| ... and with another remediation instead (e.g. workaround) | 33.5% |
| Two or more status groups (e.g. affected and fixed) | 8.8% (13% in 2025 and 2026) |
| `known_not_affected` statements | 1.5% |
| `under_investigation` statements | 0.0% |

At product level, 4,927 of 13,232 affected product entries (37.2%) have no
installable fix in the advisory.

## Validation of the fix heuristic

Remediation categories in this corpus are coded inconsistently: update
instructions often appear as `mitigation`, and entries such as "the vendor
did not respond" appear as `vendor_fix`. The script therefore classifies
remediation *texts*, regardless of category, as offering an installable fix
(update or upgrade to a version, "fixed in version", a released patch or
firmware) unless the text says a fix is unavailable.

A manual check of 24 randomly drawn advisories from 2023 to 2026 (seed 23 in
the validation snippet used during development) found 11 of 12 advisories
flagged "without installable fix" correctly flagged (the exception lists
fixed versions in a format the heuristic misses) and 12 of 12 unflagged
advisories correctly unflagged. An earlier, narrower heuristic was revised
after a first check of 15 flagged advisories showed 4 false positives
(version names such as "R18", "released the following firmware"). The
category-based rows in `summary_cisa_ot.md` are reported for transparency
only.

## What this does and does not show

* Scope qualifiers are the norm: nearly nine in ten advisories state affected
  versions as ranges. Dropping or coarsening such a qualifier changes the
  claim, which is the kind of reduction CEI's soundness check rejects.
* For roughly two in five advisories, at least one affected product has no
  installable fix at publication; operators then depend on conditions and
  interim measures rather than on a patch.
* Public advisories rarely contain negative (`known_not_affected`) or
  unresolved (`under_investigation`) statements. Such statements are
  typically exchanged in vendor VEX documents or bilateral notices, which
  this corpus does not cover. Vendor CSAF feeds (e.g. of large ICS vendors or
  CERT@VDE) would complement it; they could not be fetched from this
  environment.
* The corpus shows what is published, not what was withheld. It supports the
  relevance of conditional claims, not the frequency of disclosure conflicts.
