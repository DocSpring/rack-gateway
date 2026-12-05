#!/usr/bin/env bash
# Checks the generated OpenAPI spec (web/src/api/openapi.json; `task generate` keeps it in step with the handlers'
# swag annotations).
#
#   scripts/check_openapi.sh [<base commit>]
#
# - Redocly lints it (rules in redocly.yaml, reasoned exceptions in .redocly.lint-ignore.yaml).
# - oasdiff compares it with the base commit's (default origin/main; CI passes the pull request's base or the push's
#   previous commit) and fails on a breaking change. People run CLIs older than the gateway they talk to, and the
#   phone app updates on its own schedule, so a change that breaks an older client needs a decision. When it's
#   intended, a commit message between the base and HEAD says so with [breaking-api] and why.
set -euo pipefail
cd "$(dirname "$0")/.."

spec=web/src/api/openapi.json
base=${1:-origin/main}
marker='[breaking-api]'

redocly lint "$spec"

if [ "$base" = "0000000000000000000000000000000000000000" ] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
  echo "check_openapi: no base commit to compare the API with."
  exit 0
fi

old=$(mktemp)
trap 'rm -f "$old"' EXIT
if ! git show "$base:$spec" >"$old" 2>/dev/null; then
  echo "check_openapi: $base has no $spec to compare with."
  exit 0
fi

if oasdiff breaking "$old" "$spec" --fail-on ERR; then
  echo "check_openapi: no breaking API changes since $base."
  exit 0
fi
if git log --format=%B "$base..HEAD" | grep -qF "$marker"; then
  echo "check_openapi: breaking API changes since $base, allowed by $marker in a commit message."
  exit 0
fi
echo "check_openapi: the changes above break clients built against $base's API (an older CLI or phone app)." >&2
echo "Make the change additive, or say why it's fine with $marker in a commit message." >&2
exit 1
