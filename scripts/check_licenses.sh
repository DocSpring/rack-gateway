#!/usr/bin/env bash
# Fails when a dependency of something we publish has a licence outside the allow list below: the Go modules (the
# gateway and the CLI), the web app's packages (embedded in the gateway) and the docs site's. mock-oauth is a test
# server and is never published. OSV-Scanner reads the licences from deps.dev; osv-scanner.toml holds the exceptions,
# each with its reason. Vulnerabilities are left to govulncheck and `task sec:js`.
#
#   scripts/check_licenses.sh
set -euo pipefail
cd "$(dirname "$0")/.."

# Permissive licences, plus MPL-2.0 (copyleft only for the MPL files themselves, which we don't modify) and CC-BY-4.0
# (attribution, for data such as caniuse-lite).
allowed=MIT,MIT-0,Apache-2.0,BSD-2-Clause,BSD-3-Clause,0BSD,ISC,Unlicense,CC0-1.0,BlueOak-1.0.0,Python-2.0,MPL-2.0,CC-BY-4.0

out=$(mktemp)
log=$(mktemp)
trap 'rm -f "$out" "$log"' EXIT
status=0
osv-scanner scan source --config osv-scanner.toml --licenses="$allowed" --format json --output-file "$out" \
  -L go.mod -L web/bun.lock -L docs/bun.lock >"$log" 2>&1 || status=$?
# 1 means it found something (a licence or a vulnerability); anything higher is an error.
if [ "$status" -gt 1 ] || ! jq -e '.results | length > 0' "$out" >/dev/null 2>&1; then
  cat "$log" >&2
  echo "check_licenses: osv-scanner failed (exit $status) or scanned nothing" >&2
  exit 1
fi

violations=$(jq -r '.results[] | (.source.path | sub(".*/"; "")) as $file | .packages[]
  | select((.license_violations // []) | length > 0)
  | "\(.package.ecosystem) \(.package.name) \(.package.version) (\($file)): \(.license_violations | join(", "))"' "$out")
if [ -n "$violations" ]; then
  echo "check_licenses: licences outside the allow list in scripts/check_licenses.sh:" >&2
  echo "$violations" >&2
  echo "Replace the package, or add it to osv-scanner.toml with the reason its licence is fine." >&2
  exit 1
fi
echo "check_licenses: $(jq '[.license_summary[].count] | add' "$out") package versions, every licence allowed."
