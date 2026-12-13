#!/usr/bin/env bash
# Collects the sources of the project site (site/ plus the Markdown documentation) in <out>, for Jekyll.
# Usage: scripts/build-site.sh <out>
set -euo pipefail
out="${1:?usage: build-site.sh <out>}"
cd "$(dirname "$0")/.."
mkdir -p "$out"
cp -R site/. docs llm.md CHANGELOG.md CONTRIBUTING.md "$out"
