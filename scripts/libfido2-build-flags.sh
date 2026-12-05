#!/usr/bin/env bash
# Prints the `go build` flag that links the macOS CLI against a libcbor matching Homebrew's libfido2, or nothing on
# other platforms.
#
# go-libfido2 links Homebrew's static libfido2 with a libcbor.a of its own, an older version (Homebrew's libcbor has
# no static library). A libfido2 built against a newer libcbor calls functions that copy lacks (libfido2 1.17.0_2,
# built against libcbor 0.15, calls _cbor_decref_free), and the link fails. So this builds a static libcbor from the
# source Homebrew built its libcbor from (brew fetch checks the formula's checksum), copies go-libfido2 with its link
# line pointing at that library, and prints a -modfile flag: a copy of go.mod that replaces go-libfido2 with the copy.
#
# Usage: go build $(scripts/libfido2-build-flags.sh) ...
set -euo pipefail

[ "$(go env GOOS)" = "darwin" ] || exit 0
[ "$(go env CGO_ENABLED)" = "1" ] || exit 0

module="github.com/keys-pub/go-libfido2"
arch="$(go env GOARCH)"
module_dir="$(go mod download -json "$module" | jq -r '.Dir // empty')"
if [ ! -d "$module_dir" ]; then
  echo "Error: go mod download didn't give a directory for ${module}" >&2
  exit 1
fi
cgo_file="fido2_static_${arch}.go"
bundled_libcbor="\${SRCDIR}/darwin/${arch}/lib/libcbor.a"
if ! grep -qF "$bundled_libcbor" "${module_dir}/${cgo_file}"; then
  echo "Error: ${module} no longer links ${bundled_libcbor}: update this script" >&2
  exit 1
fi

# libfido2 was built against the installed libcbor, and brew fetch gets the formula's source: they must be the same.
installed="$(brew list --versions libcbor | awk '{print $2}')"
formula="$(brew info --json=v2 libcbor | jq -r '.formulae[0].versions.stable')"
if [ -z "$installed" ] || [ "$installed" != "$formula" ]; then
  echo "Error: libcbor ${installed:-is not installed}, but its formula is ${formula}: brew upgrade libfido2 libcbor" >&2
  exit 1
fi

work_dir="${TMPDIR:-/tmp}/rack-gateway-libcbor-${installed}"
libcbor="${work_dir}/install/lib/libcbor.a"
if [ ! -f "$libcbor" ]; then
  brew fetch --quiet --build-from-source --formula libcbor >&2
  tarball="$(brew --cache --build-from-source --formula libcbor)"
  rm -rf "$work_dir"
  mkdir -p "${work_dir}/src"
  tar -xzf "$tarball" -C "${work_dir}/src" --strip-components 1
  cmake -S "${work_dir}/src" -B "${work_dir}/build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE=OFF -DWITH_EXAMPLES=OFF -DCMAKE_INSTALL_PREFIX="${work_dir}/install" >&2
  cmake --build "${work_dir}/build" --parallel >&2
  cmake --install "${work_dir}/build" >&2
fi

module_copy="${work_dir}/go-libfido2"
rm -rf "$module_copy"
cp -R "$module_dir" "$module_copy"
chmod -R u+w "$module_copy"
BUNDLED="$bundled_libcbor" LIBCBOR="$libcbor" \
  perl -pi -e 's/\Q$ENV{BUNDLED}\E/$ENV{LIBCBOR}/g' "${module_copy}/${cgo_file}"

repo_root="$(git rev-parse --show-toplevel)"
cp "${repo_root}/go.mod" "${work_dir}/go.mod"
cp "${repo_root}/go.sum" "${work_dir}/go.sum"
go mod edit -modfile="${work_dir}/go.mod" -replace="${module}=${module_copy}"
echo "-modfile=${work_dir}/go.mod"
