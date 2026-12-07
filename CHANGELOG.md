# Changelog

## 0.9.0 (2026-11)

First release with the credibility fixes plus the detection-review features.
(0.8.0 was never published: its changes are folded in here.)

Reliability and correctness:

- scanner: multi-document YAML support (Sigma collections: one rule per document)
- scanner: unparsable, empty and non-mapping documents are reported instead of
  crashing the whole run; each good rule in the same directory still counts
- scanner: MITRE URL form `/techniques/T1059/001/` now yields `T1059.001`
- gate: coverage denominator is the scoped technique set, not the whole map
- gate: conventional ATT&CK rollup — a tagged sub-technique covers its parent;
  rule paths, skipped and unmapped IDs are de-duplicated
- cli: `--db` is validated and artifact write failures are clean errors (exit 2)
- cli: `--version` reports the package version; pyproject bumped to 0.9.0
- attck: map completed with T1047, T1105, T1070, T1070.006, T1564, T1564.001
  (32 rules cover 45/60 techniques with zero unmapped IDs)
- rules: four wrong-org references fixed; three duplicate-key rule bugs fixed —
  `lynx-account-created`, `lynx-hidden-file-attribute` and
  `lynx-timestamp-change` had a duplicated YAML key, so only the last value of
  the condition was being kept

Detection-review features:

- `--check`: rule hygiene linter (required keys, UUID/date format, ATT&CK tags,
  condition references, duplicate YAML keys); exit 1 on issues
- `--validate DIR`: fixture-based rule validation with a deliberately small
  matcher (equals, contains, contains|all, endswith, startswith, and/or/not);
  17 fixtures shipped; exit 1 on mismatch
- `--queries PATH`: starter SPL/KQL queries derived from the rule logic
  (subset; not a Sigma converter)
- `--backlog PATH`: prioritised gap backlog with deterministic Sigma rule stubs
- `--baseline PATH` + `--max-drop`: coverage regression gate, bootstrapped on
  the first run
- JSON summary: `schema_version`, `per_tactic` and `gaps`
- tests: 54 (89% line coverage); all sample artifacts regenerated from one run

## 0.8.0 (2026-11)

- scanner: multi-document YAML support (Sigma collections: one rule per document)
- scanner: unparsable, empty and non-mapping documents are reported instead of
  crashing the whole run; each good rule in the same directory still counts
- scanner: MITRE URL form `/techniques/T1059/001/` now yields `T1059.001`
  (previously only `T1059`)
- gate: coverage denominator is the scoped technique set, not the whole map
  (`--include execution --min-coverage 30` now measures the scoped set)
- gate: conventional ATT&CK rollup — a tagged sub-technique covers its parent
  technique; rule paths per technique are de-duplicated
- gate: skipped and unmapped technique IDs are de-duplicated
- cli: `--db` is validated (bad file/shape = clean error, exit 2) and artifact
  write failures are clean errors instead of tracebacks
- cli: `--version` reports the package version; pyproject bumped to 0.8.0
- attck: curated map completed with T1047, T1105, T1070, T1070.006, T1564,
  T1564.001 — 32 rules now cover 45/60 techniques with zero unmapped IDs
- rules: four references pointed at the wrong GitHub org (fixed)
- docs/artifacts: every file in `sample/` regenerated from one real run, the
  fabricated CLI screenshot and stale captures removed, README numbers corrected
- tests: 37 (was 24) — scanner contracts, scoped gate math, rollup, version

## 0.7.0 (2026-10)

- ten new rules converted from the SOCAtelier Elastic detections:
  ping sweep, archiver on sensitive folders, process from unusual
  directory, Suricata SCAN/EXPLOIT alerts, RDP file creation, suspicious
  named pipes, Defender exclusion, Office spawning script host, UAC
  bypass registry hijack
- coverage of the 54-technique snapshot raised from 24 to 39 techniques
  (72 percent)
- all rule IDs are now valid UUIDs; owner fields normalized to author

## 0.6.0 (2026-10)

- ATT&CK Navigator layer export
- `--strict` mode: unparseable rule files fail the run instead of being skipped
- per-tactic minimum coverage (`--min-tactic-coverage`)
- CI: ruff lint, pytest with coverage, PyPI publish workflow
- test suite grown from 17 to 24 tests
- coverage gate kept at 40 percent for the curated 54-technique snapshot

## 0.5.0 (2026-06)

- rebuilt the parser and coverage engine as standalone modules
  (scanner / attck / gate / out)
- curated ATT&CK snapshot replaces the generated database file
- new HTML theme with matrix, rows, heat and report layouts
- renamed sample rules with lynx- prefixes

## 0.4.x (2026-03 / 2026-04)

- early prototype with the coverage matrix and badge output

## 0.5.1 (2026-09-30)

- Added --min-coverage gate threshold (exit 2 when below), --csv output.
- Coverage gate now runs in CI against rules/ at a 60% minimum.
- Test suite grew from 11 to 15 tests.

## 0.5.2 (2026-09-30)

- Added --gaps: Markdown detection coverage workbook with the uncovered techniques and next actions.
- 17 tests.

## 0.6.0 (2026-10-01)

- Added --navigator: ATT&CK Navigator layer export (covered techniques at
  score 100, gaps at score 0).
- Added --strict: exit 1 when any rule file cannot be parsed. scan_rules()
  now reports broken files instead of silently dropping them.
- Added --min-tactic-coverage: fail the gate when a single tactic drops
  below the threshold, not only the overall coverage.
- CI now runs ruff, pytest-cov, and the strict coverage gate; the gate job
  uploads a Navigator layer alongside the HTML/JSON/badge artifacts.
- Packaging: PEP 639 SPDX license, setuptools>=77, version 0.6.0.
