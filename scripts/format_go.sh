#!/usr/bin/env bash
# Formats Go files the way the repo wants them: gofmt -s, goimports with this module as the local import group, then
# gofumpt. The pre-commit hook runs it on the staged files and stages the result; CI doesn't check formatting.
#
# Usage: scripts/format_go.sh [file.go ...]   (no arguments: every tracked Go file)
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

files=()
if [ "$#" -gt 0 ]; then
  for file in "$@"; do
    case "$file" in
      *.go) [ -f "$file" ] && files+=("$file") ;;
    esac
  done
else
  while IFS= read -r file; do
    files+=("$file")
  done < <(git ls-files '*.go')
fi

[ "${#files[@]}" -gt 0 ] || exit 0

gofmt -s -w "${files[@]}"
goimports -local github.com/DocSpring/rack-gateway -w "${files[@]}"
gofumpt -w "${files[@]}"
