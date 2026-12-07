#!/bin/bash
# SigScope quickstart: run the test suite and regenerate every artifact in
# sample/ from one real run. The same command proves the README numbers.
#
# Install is optional: the CLI runs as "python3 -m coverage_gate.cli", so this
# script also works on a PEP 668 "externally managed" Python where pip refuses
# to install packages system-wide.
set -e
cd "$(dirname "$0")"
if ! python3 -m pip install -e . -q 2>/dev/null; then
  echo "note: editable install skipped (externally managed Python); using module invocation"
fi
python3 -m pytest -q
python3 -m coverage_gate.cli rules --check --quiet > sample/hygiene.txt
python3 -m coverage_gate.cli rules --validate fixtures --quiet > sample/validation.txt
python3 -m coverage_gate.cli rules --html sample/report.html --style report --quiet
python3 -m coverage_gate.cli rules --html sample/report-rows.html --style rows --quiet
python3 -m coverage_gate.cli rules --html sample/report-heat.html --style heat --quiet
python3 -m coverage_gate.cli rules --html sample/coverage_report.html --style matrix --quiet
python3 -m coverage_gate.cli rules --json sample/summary.json --quiet
python3 -m coverage_gate.cli rules --navigator sample/layer.json --quiet
python3 -m coverage_gate.cli rules --badge sample/badge.svg --quiet
python3 -m coverage_gate.cli rules --csv sample/coverage.csv --quiet
python3 -m coverage_gate.cli rules --gaps sample/gaps.md --quiet
python3 -m coverage_gate.cli rules --backlog sample/backlog.md --quiet
python3 -m coverage_gate.cli rules --queries sample/queries.md --quiet
rm -f sample/baseline.json
python3 -m coverage_gate.cli rules --baseline sample/baseline.json --quiet
cp sample/badge.svg sample/coverage_badge.svg
python3 -m coverage_gate.cli rules > sample/cli-run.txt
echo "Artifacts regenerated in sample/ ($(grep -o 'coverage [0-9]*%' sample/badge.svg))"
