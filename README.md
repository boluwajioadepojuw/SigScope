# SigScope

[![CI](https://github.com/boluwajioadepojuw/SigScope/actions/workflows/ci.yml/badge.svg)](https://github.com/boluwajioadepojuw/SigScope/actions/workflows/ci.yml)

A small Python tool for detection engineers. It answers one question:
which MITRE ATT&CK techniques do my Sigma rules actually cover, and
where are the gaps?

It works fully offline, reads local rule files, and is designed to run in CI:
minimum coverage, per-tactic minimums, a coverage-regression gate
(`--baseline`) and strict parsing all fail the build.

**Current state of the bundled rule set:** 32 Sigma rules cover **45 of 60**
techniques (75%), with 15 gaps and **zero unmapped technique IDs**. Every file
in [`sample/`](sample/) comes from one real run; [`run.sh`](run.sh) regenerates
them all.

## Screenshots

Captured from a real run (45 of 60 techniques, 75%):

CLI output (rendered from `sample/cli-run.txt`, a real run):

![CLI run](screenshots/sigscope-cli.png)

Coverage report and heat view:

![coverage report](screenshots/sigscope-report.png)

![heat view](screenshots/sigscope-heatmap.png)

All five captures and the capture instructions: [`screenshots/README.md`](screenshots/README.md).

## What it does

- parses Sigma rules from file(s), directory(ies) or glob pattern(s), including
  multi-document files (Sigma collections: one rule per `---` document)
- reports broken input instead of hiding it: YAML syntax errors, empty files,
  non-mapping documents and documents with neither `title` nor `detection`
  are listed; `--strict` turns them into a failed run
- extracts technique IDs from `attack.tNNNN` tags and from references,
  including the MITRE URL form `.../techniques/T1059/001/`
- applies conventional ATT&CK rollup: a rule tagged `T1059.001` also counts as
  coverage for `T1059`
- reports coverage per tactic and per technique, and lists the gaps
- renders four standalone HTML layouts (matrix, rows, heatmap, report), plus
  JSON, CSV, an SVG badge, a Markdown gap workbook and an ATT&CK Navigator layer
- gates a build with `--min-coverage`, `--min-tactic-coverage`, `--strict`
  and `--baseline` (coverage regression vs a previous JSON summary)
- scopes analysis with `--include` / `--ignore` (tactic names or technique
  prefixes, comma or space separated); the coverage denominator follows the scope
- lints rule hygiene with `--check`: required keys, UUID/date formats, ATT&CK
  tag shapes, condition references to existing selections, duplicate YAML keys
- validates rules against JSON event fixtures with `--validate DIR` (a small
  matcher for the modifiers this rule set uses)
- emits a prioritised gap backlog with Sigma rule stubs (`--backlog`) and a pack
  of starter SPL/KQL queries derived from the rule logic (`--queries`)

## How coverage is counted

1. each rule document is scanned for technique IDs in `tags` (`attack.t1059.001`)
   and `references` (URLs); duplicates are removed per rule
2. a tagged sub-technique also covers its parent technique (`T1059.001` -> `T1059`)
3. the rules behind each technique are de-duplicated, so one rule counts once
4. the denominator is the number of techniques **in scope** — the whole curated
   map by default (60), or only the scoped subset with `--include` / `--ignore`
5. gaps are the in-scope techniques with no covering rule

Coverage itself is tag/reference accounting. Two separate features check the
rules themselves: `--check` lints rule structure and `--validate` runs a small
fixture-based matcher; neither is a full Sigma engine — see the limits below.

## Install

```bash
pip install -e .
```

CI also runs the tool as its own gate: `sig-scope rules --min-coverage 70 --strict`.

## Use

```bash
sig-scope rules --html report.html
sig-scope rules --html report.html --badge badge.svg --csv out.csv \
  --gaps gaps.md --navigator layer.json \
  --min-coverage 70 --strict
# per-tactic gate: scope to the tactics you write rules for
sig-scope rules --include execution,persistence --min-tactic-coverage 30
# scoped reporting: denominator becomes the scoped technique set
sig-scope rules --include execution --json scoped.json
# detection-review workflow artifacts
sig-scope rules --check --validate fixtures --backlog backlog.md --queries queries.md
# coverage regression gate (the baseline file is created on the first run)
sig-scope rules --json coverage.json --baseline baseline.json --max-drop 0
```

- `--navigator` writes an ATT&CK Navigator layer: covered techniques score 100,
  gaps score 0. Load it at the ATT&CK Navigator site.
- `--strict` fails (exit 1) when any rule document cannot be parsed.
- `--min-coverage` / `--min-tactic-coverage` fail with exit 2.
- `--quiet` suppresses the terminal table; artifacts are still written.

## Detection-review workflow

```bash
# 1. lint the rules (structure, references, duplicate keys) - exit 1 on issues
sig-scope rules --check
# 2. validate rules against sample events - exit 1 on mismatch
sig-scope rules --validate fixtures
# 3. coverage report + prioritised backlog + starter queries
sig-scope rules --html report.html --backlog backlog.md --queries queries.md
# 4. gate the build: thresholds, strict parsing, regression vs last run
sig-scope rules --min-coverage 70 --strict --baseline baseline.json --max-drop 0
```

On the bundled rule set: `--check` reports 0 issues, `--validate` passes
**17/17 fixtures**, coverage is **45/60 (75%)** and the backlog lists **15 gaps**.

## Outputs

Every file below is generated by [`run.sh`](run.sh) from the bundled rules:

| File | Format | Content |
| --- | --- | --- |
| [sample/report.html](sample/report.html) | HTML | per-technique report (tactic, name, rules) |
| [sample/report-rows.html](sample/report-rows.html) | HTML | rows view |
| [sample/report-heat.html](sample/report-heat.html) | HTML | heat view: rule count per technique |
| [sample/coverage_report.html](sample/coverage_report.html) | HTML | ATT&CK matrix view (hit/miss) |
| [sample/summary.json](sample/summary.json) | JSON | covered IDs, counts, coverage %, unmapped IDs |
| [sample/layer.json](sample/layer.json) | JSON | ATT&CK Navigator layer |
| [sample/coverage.csv](sample/coverage.csv) | CSV | covered techniques and rule counts |
| [sample/gaps.md](sample/gaps.md) | Markdown | uncovered techniques + next actions |
| [sample/badge.svg](sample/badge.svg) | SVG | coverage badge (75%) |
| [sample/backlog.md](sample/backlog.md) | Markdown | prioritised gaps + a Sigma rule stub per gap |
| [sample/queries.md](sample/queries.md) | Markdown | starter SPL/KQL queries derived from the rule logic |
| [sample/baseline.json](sample/baseline.json) | JSON | coverage snapshot used by `--baseline` |
| [sample/hygiene.txt](sample/hygiene.txt) | text | `--check` output |
| [sample/validation.txt](sample/validation.txt) | text | `--validate` output |
| [sample/cli-run.txt](sample/cli-run.txt) | text | exact terminal output of a real run |

## What it does not do

- **coverage is still tag-based**, not a statement that a detection works.
  `--validate` proves a rule matches the event it should for the **17 shipped
  fixtures** only, using a deliberately small matcher; it is not a full Sigma
  engine. A rule can still be tagged, pass its fixture and be noisy in production.
- **`--check` is a linter, not a full Sigma schema validator.** It checks the
  keys, ids, dates, ATT&CK tags, condition references and duplicate YAML keys it
  knows about; unknown modifiers are not validated.
- **does not ship the full enterprise ATT&CK matrix.** `coverage_gate/attck.py`
  is a curated 60-technique snapshot for this lab; extend it or pass `--db` with
  your own `{"T1234": {"name": "...", "tactic": "..."}}`.
- **does not convert Sigma to SPL / KQL / ES|QL.**

## Notes on the bundled rule set

- `lynx-scheduled-task.yml` and `lynx-schtasks-persistence.yml` are two variants
  of the same T1053.005 detection; per-technique "rule(s)" counts are rule
  counts, not distinct detection ideas.
- `lynx-art-execution.yml` and `lynx-ps1-execution-policy-bypass.yml` share
  logsource and technique tags but detect different command lines.
- four rule references pointed at the wrong GitHub org before v0.9.0; they are fixed.
- three rules had a duplicated YAML key (`CommandLine|contains` twice), so only
  the last condition value was kept; found by `--check` and fixed in v0.9.0.

## Regenerate every artifact

```bash
bash run.sh
```

This runs the test suite and rewrites everything in `sample/`, so the README
numbers and the artifacts cannot drift apart. It also tries an editable install;
on a PEP 668 "externally managed" Python it skips the install and uses
`python3 -m coverage_gate.cli` instead, so the command still works.

## Flow

```mermaid
flowchart TD
    A[Sigma rule files] --> B[scanner: YAML documents + tags/references]
    B --> C[map onto curated ATT&CK set]
    C --> D[rollup sub-technique to parent]
    D --> E[coverage + gaps per tactic]
    E --> F[HTML matrix / rows / heat / report]
    E --> G[CSV + JSON + badge]
    E --> H[gap workbook + Navigator layer]
    E --> Q[backlog + starter SPL/KQL queries]
    B --> L[--check: rule hygiene]
    A --> V[--validate: fixture events]
    E --> I{thresholds / baseline OK?}
    I -->|no| J[exit 2 - CI build fails]
    I -->|yes| K[exit 0]
```

## Related projects

- [SOCAtelier](https://github.com/boluwajioadepojuw/SOCAtelier) — the SOC lab where the bundled lynx rules were written
- [SplunkHarbor](https://github.com/boluwajioadepojuw/SplunkHarbor) — Splunk ingestion for the same Windows telemetry
- [IocVerdict](https://github.com/boluwajioadepojuw/IocVerdict) — IOC enrichment for the indicators the rules surface
- [DomainSieve](https://github.com/boluwajioadepojuw/DomainSieve) — NRD feed to Suricata rules on the gateway
- [ArpSieve](https://github.com/boluwajioadepojuw/ArpSieve) — ARP spoofing detection on the local segment

## Author

Boluwaji Oluwaseyi Adepoju

Parts of the code, tests and documentation were produced with AI assistance
and then reviewed, tested and corrected.

## License

MIT
