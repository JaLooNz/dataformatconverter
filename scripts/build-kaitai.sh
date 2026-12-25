#!/bin/sh
# Rebuilds public/lib/kaitai/ (Structure tab parsers). Dev-time only, needs
# network access; nothing installed here ends up in the repository or the
# Docker image.
#
#   scripts/build-kaitai.sh                 # pinned versions below
#   FORMATS_REF=master scripts/build-kaitai.sh
#
# The Kaitai Struct compiler is GPL-3.0-or-later: it is installed into a
# temporary directory and only run, never copied into this repository.
set -eu

KSC_VERSION="${KSC_VERSION:-0.11.0}"          # kaitai-struct-compiler (npm)
RUNTIME_VERSION="${RUNTIME_VERSION:-0.11.0}"  # kaitai-struct runtime (npm, Apache-2.0)
YAML_VERSION="${YAML_VERSION:-2.8.1}"         # yaml parser for .ksy files (npm, ISC)
FORMATS_REPO="${FORMATS_REPO:-https://github.com/kaitai-io/kaitai_struct_formats}"
FORMATS_REF="${FORMATS_REF:-41667e5bf0ba10a454e20f2f059aa1750f4c9a7f}"

HERE="$(cd "$(dirname "$0")" && pwd)"
TOOLS="${TOOLS_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/kaitai-build.XXXXXX")}"
echo "Tools directory: $TOOLS"

mkdir -p "$TOOLS"
cd "$TOOLS"
[ -f package.json ] || echo '{"private":true}' > package.json
npm install --no-audit --no-fund --silent \
  "kaitai-struct-compiler@$KSC_VERSION" "kaitai-struct@$RUNTIME_VERSION" "yaml@$YAML_VERSION"

if [ ! -d kaitai_struct_formats/.git ]; then
  git init -q kaitai_struct_formats
  git -C kaitai_struct_formats remote add origin "$FORMATS_REPO"
fi
git -C kaitai_struct_formats fetch -q --depth 1 origin "$FORMATS_REF"
git -C kaitai_struct_formats checkout -q FETCH_HEAD

node "$HERE/build-kaitai.js" --tools "$TOOLS" --formats "$TOOLS/kaitai_struct_formats"
echo "Done. Run 'npm test' to check the result. You can delete $TOOLS."
