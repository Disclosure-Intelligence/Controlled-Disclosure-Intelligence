# Redaction stress test on software-supply-chain VEX (Section 6, E4b)

Same question and classification as E4 (`../redaction/`), applied to the
per-CVE CSAF VEX documents of two Linux distributors. These documents state,
for each CVE, the status of *components inside products* (source packages,
container images, Java libraries as components of RHEL, OpenShift, SLES ...).
Only CVEs of 2023 or later are used.

| Source | Snapshot | SHA-256 of the archive |
|---|---|---|
| Red Hat, `https://security.access.redhat.com/data/csaf/v2/vex/csaf_vex_2026-11-08.tar.zst` | 8 Nov 2026 (retrieved 20 Nov 2026); matches the published `.sha256` | `3e6f1e7cded86716784b6b15f28841c5bfd44bd8f75a7e73ca31effa34c9630e` |
| SUSE, `https://ftp.suse.com/pub/projects/security/csaf-vex.tar.bz2` | 19 Nov 2026 (retrieved 20 Nov 2026); two downloads identical and `bzip2 -t` clean, but the published `.sha256` (`e2ff9a7a…`) does not match the archive served | `f30c922180a6af2ea1b13bdee242e754a98c870854cdba7c063c630ad18d214d` |

```sh
python -I ../redaction_stress_vex.py redhat csaf_vex_2026-11-08.tar.zst out/redhat 2023
python -I ../redaction_stress_vex.py suse   csaf-vex.tar.bz2            out/suse   2023
```

A statement is (component, product line, product stream, component version,
status). Redactions: **R1** drops all version qualifiers (component version
and product release: "openssh 8.7p1-38.el9_4.4 in RHEL 9.4 EUS" becomes
"openssh in RHEL"), **R2** drops the product line (component-wide claim),
**R3** keeps only the vendor. Binary packages are attributed to their source
package where the document allows it; architecture duplicates are merged.

Outputs per vendor: `summary.json` (all numbers used in the paper) and
`manual_check_sample.csv` (20 R1 cases drawn with seed 20261120: 10 with a
status conflict inside the document, 10 without). For the conflict cases, the
statement's own entry and the conflicting entry of the same component in
another release were looked up in the raw document; for the others, the
entry and the dropped version qualifier. All 40 classifications confirmed.

Read the statement counts with care: distributors list every binary package
name of an unfixed or unaffected source package (e.g. 20 kernel subpackages),
and these names cannot always be attributed to a source package, so the
counts per statement are inflated. The paper therefore reports documents
(CVEs), which do not depend on this. SUSE reports most fixed versions under
the CSAF status `recommended`, which, as in E4, is not counted; hence the
small number of `fixed` statements for SUSE. Some SUSE documents carry
malformed package URLs for unversioned entries (`pkg:rpm/suse/typelib-1_0@WebKit2-4_0`);
the script then uses the entry's product reference as the component name.

### Separate omissions on both complete snapshots

From `prototype/`, use Python 3.11 or later. The Red Hat archive reader
also needs `python -m pip install zstandard`.

```sh
python corpus/full_qualifier_axes.py redhat csaf_vex_2026-11-08.tar.zst --out redhat-axes.json
python corpus/full_qualifier_axes.py suse csaf-vex.tar.bz2 --out suse-axes.json
```

The reader verifies the compressed bytes against the hashes above. It reuses
the original component normalization and counts each eligible document once.
For each component, product line and CVE, it tests whether a reassuring label
(`fixed` or `not_affected`) and a more cautious label group together by the
unchanged stream/package-version pair, by the stream alone, by the package
version alone, or by neither qualifier. Matching requires literal equality
on retained fields, including two absent versions. A missing package version
is never assigned to a specific build. These counts describe records in a
publisher's data and cannot establish installation or version correspondence
across product releases. The two single-omission counts can overlap.

| Document with matching labels | Red Hat (39,230) | SUSE (26,310) |
|---|---:|---:|
| Both qualifiers retained | 1,306 | 124 |
| Package version omitted | 1,350 | 147 |
| Product release omitted | 10,272 | 9,609 |
| Both omitted | 13,527 | 9,721 |

Subtracting the unchanged control from the last row gives 12,221 and 9,597 documents that first acquire a match under joint omission. Documents already matched in the control may also acquire further matches. The
joint projection and document total must reproduce the archived R1 results.

### Separate omissions on the archived J2C pairs

From `prototype/`, run `python corpus/qualifier_axes.py --out corpus/redaction_vex/j2c_qualifier_axes.csv`.
The ten pairs were selected for different product releases and a conflicting
status. Four have no component version on either entry, so omitting the
product release alone coalesces their literal qualifiers. In the other six
the published source has a component version while its sibling entry has no
version. The archive does not determine whether that exact component version
exists in the other release. Omitting only the component version leaves both
release names distinct in every sampled pair. These counts do not estimate
the frequency of either single omission in the vendor corpora.

In the full-corpus summaries `negative_or_fixed_understated` counts a
`fixed` or `not_affected` statement overlapping a *higher-ranked* label
after redaction. That label is `affected` or `under_investigation`. SUSE
has no pending labels in the snapshot; Red Hat does.
