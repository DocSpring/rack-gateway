#!/usr/bin/env bash
# Checks the gateway's SQL migrations before they reach a deployed database.
#
#   scripts/check_migrations.sh [<base commit>]
#
# The base defaults to origin/main; CI passes the pull request's base or the push's previous commit.
#
# - Each file is named <14-digit timestamp>_<snake_case>.sql, and each timestamp is used once. The runner records
#   only the timestamp, so a second file with the same one is skipped on every database that applied the first.
# - Every migration on the base is still there under the same name, and every new one sorts after all of them: a
#   database that already applied the base's migrations would run an earlier one out of order.
# - Every migration in the latest v* release on the base is unchanged: deployed databases have already run it.
# - Squawk lints the migrations that are new or changed since the base (settings in .squawk.toml), for statements
#   the release still serving during `migrate` may not survive, and for locks that would stall it.
set -euo pipefail
cd "$(dirname "$0")/.."

dir=internal/gateway/db/migrations
pattern='^[0-9]{14}_[a-z0-9_]+\.sql$'
base=${1:-origin/main}

fail() {
  echo "check_migrations: $*" >&2
  exit 1
}

names() { grep -E "$pattern" | sort || true; }

now=$(cd "$dir" && printf '%s\n' *)
bad=$(grep -vE "$pattern" <<<"$now" || true)
[ -z "$bad" ] || fail "not named <YYYYMMDDHHMMSS>_snake_case.sql: $(paste -sd' ' - <<<"$bad")"
now=$(names <<<"$now")

dupes=$(cut -c1-14 <<<"$now" | uniq -d)
for v in $dupes; do
  fail "$v is used by more than one migration ($(grep "^$v" <<<"$now" | paste -sd' ' -)): give the newer one a new timestamp"
done

count=$(wc -l <<<"$now" | tr -d ' ')
if [ "$base" = "0000000000000000000000000000000000000000" ] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
  echo "check_migrations: $count migrations, each timestamp once (no base commit to compare with)."
  exit 0
fi

before=$(git ls-tree --name-only "$base" "$dir/" | sed 's#.*/##' | names)
for f in $before; do
  grep -qxF "$f" <<<"$now" ||
    fail "$f is on $base already, so a database may have applied it: never rename or delete it"
done

top=$(tail -1 <<<"$before" | cut -c1-14)
added=0
for f in $now; do
  grep -qxF "$f" <<<"$before" && continue
  added=$((added + 1))
  if [ -n "$top" ] && [ "${f:0:14}" -le "$top" ]; then
    fail "$f is new, but $base already has migrations up to $top: give it a timestamp after that"
  fi
done

release=$(git tag --merged "$base" --list 'v*' --sort=-version:refname | head -1)
if [ -n "$release" ]; then
  for f in $(git ls-tree --name-only "$release" "$dir/" | sed 's#.*/##' | names); do
    git diff --quiet "$release" -- "$dir/$f" ||
      fail "$f shipped in $release, so deployed databases have run it: never edit it, add a new migration instead"
  done
else
  echo "check_migrations: no v* release tag on $base (CI fetches the tags), so shipped migrations weren't compared."
fi

lint=$( (
  git diff --name-only --diff-filter=AM "$base" -- "$dir"
  git ls-files --others --exclude-standard -- "$dir"
) | grep -E '\.sql$' | sort -u || true)
if [ -n "$lint" ]; then
  xargs squawk <<<"$lint"
fi

echo "check_migrations: $count migrations, each timestamp once, $added new since $base, $(wc -w <<<"$lint" | tr -d ' ') linted."
