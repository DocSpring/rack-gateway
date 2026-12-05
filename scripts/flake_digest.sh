#!/usr/bin/env bash
# The week's flaky tests, from GitHub Actions (the weekly Flake digest workflow runs this):
#
# - Web E2E tests that failed and then passed on one of Playwright's CI retries, from the results each E2E run saves
#   (the playwright-results artifact). It fails when a test flaked in more runs than the budget, so the failed
#   workflow reaches whoever watches the repository's CI; otherwise it only prints the digest.
# - Jobs that failed and then passed when someone re-ran them (any workflow). Go tests and the CLI E2E suite don't
#   retry, so a flake there shows up only this way. These are listed but don't count towards the budget.
#
#   GH_TOKEN=... scripts/flake_digest.sh [<days, default 7>]
set -euo pipefail

repo=${GITHUB_REPOSITORY:-DocSpring/rack-gateway}
days=${1:-7}
budget=2 # the most runs a test may flake in per week

since=$(date -u -v-"${days}"d +%F 2>/dev/null || date -u -d "${days} days ago" +%F)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

out() { printf '%s\n' "$*" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"; }

# One line per flaky test per run: "<run id>\t<file>:<line> <title>".
flaky="$work/flaky.tsv"
: >"$flaky"
e2e_runs=0
gh api --paginate "repos/$repo/actions/workflows/e2e.yml/runs?status=completed&created=%3E%3D$since&per_page=100" \
  --jq '.workflow_runs[] | [.id, .head_branch] | @tsv' >"$work/e2e-runs.tsv"
while IFS=$'\t' read -r run branch; do
  e2e_runs=$((e2e_runs + 1))
  for artifact in $(gh api "repos/$repo/actions/runs/$run/artifacts" \
    --jq '.artifacts[] | select(.name == "playwright-results" and (.expired | not)) | .id'); do
    gh api "repos/$repo/actions/artifacts/$artifact/zip" >"$work/results.zip"
    unzip -p "$work/results.zip" results.json |
      jq -r --arg run "$run" --arg branch "$branch" '.. | objects | select(has("specs")) | .specs[] | . as $spec
        | .tests[] | select(.status == "flaky") | [$run, "\($spec.file):\($spec.line) \($spec.title)", $branch] | @tsv' \
        >>"$flaky"
  done
done <"$work/e2e-runs.tsv"

out "## Flaky tests since $since"
out ""
out "$e2e_runs E2E runs. A test may flake in $budget runs a week."
out ""
# "<runs>\t<test>\t<branches>", most runs first: one row per test.
summary=$(sort -u -t$'\t' -k1,2 "$flaky" | awk -F'\t' '
  { runs[$2]++; if (index(" " branches[$2] " ", " " $3 " ") == 0) branches[$2] = branches[$2] (branches[$2] ? " " : "") $3 }
  END { for (t in runs) printf "%d\t%s\t%s\n", runs[t], t, branches[t] }' | sort -t$'\t' -k1,1nr -k2,2)
if [ -z "$summary" ]; then
  out "No test passed only on a retry."
else
  while IFS=$'\t' read -r count test branches; do
    out "- $count run(s): \`$test\` ($branches)"
  done <<<"$summary"
fi

out ""
out "## Jobs that passed only when re-run"
out ""
reruns=0
gh api --paginate "repos/$repo/actions/runs?status=success&created=%3E%3D$since&per_page=100" \
  --jq '.workflow_runs[] | select(.run_attempt > 1) | [.id, .run_attempt, .name, .head_branch, .html_url] | @tsv' \
  >"$work/reruns.tsv"
while IFS=$'\t' read -r run attempts workflow branch url; do
  for ((attempt = 1; attempt < attempts; attempt++)); do
    while IFS= read -r job; do
      [ -n "$job" ] || continue
      reruns=$((reruns + 1))
      out "- $workflow / $job on $branch failed on attempt $attempt: $url"
    done < <(gh api "repos/$repo/actions/runs/$run/attempts/$attempt/jobs" \
      --jq '.jobs[] | select(.conclusion == "failure") | .name')
  done
done <"$work/reruns.tsv"
[ "$reruns" -gt 0 ] || out "None."

over=$(awk -F'\t' -v budget="$budget" '$1 > budget' <<<"$summary")
if [ -n "$over" ]; then
  out ""
  out "Over the budget: fix these tests, or the cause of their flakes."
  exit 1
fi
