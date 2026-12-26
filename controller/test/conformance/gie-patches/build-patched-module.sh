#!/usr/bin/env bash
# Copies the Gateway API Inference Extension conformance module out of the Go
# module cache, applies the patches in this directory, and writes a temporary
# go.mod (for `go test -modfile`) that replaces the module with the patched copy.
# The repository's go.mod and the module cache are left untouched.
#
# Usage: build-patched-module.sh <repo-go.mod> <output-dir>
# Prints the path of the generated go.mod.
set -euo pipefail

gomod="$1"
out_dir="$2"
module=sigs.k8s.io/gateway-api-inference-extension/conformance
patch_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_dir="$(cd "$(dirname "$gomod")" && pwd)"

mod_dir="$(cd "$repo_dir" && go mod download -json "$module" | awk -F'"' '/"Dir":/ {print $4; exit}')"
[ -n "$mod_dir" ] || { echo "could not locate $module in the module cache" >&2; exit 1; }

rm -rf "$out_dir"
mkdir -p "$out_dir"
cp -R "$mod_dir" "$out_dir/src"
chmod -R u+w "$out_dir/src"

for p in "$patch_dir"/*.patch; do
	# Fail loudly if a GIE bump makes a patch stale, rather than running unpatched.
	patch --quiet --forward -p1 -d "$out_dir/src" <"$p" >&2
done

cp "$repo_dir/go.mod" "$out_dir/go.mod"
cp "$repo_dir/go.sum" "$out_dir/go.sum"
(cd "$repo_dir" && go mod edit -modfile="$out_dir/go.mod" -replace="$module=$out_dir/src")
echo "$out_dir/go.mod"
