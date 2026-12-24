#!/usr/bin/env bash
# Construit tous les binaires autonomes CyberCheck et SHA256SUMS.txt.
# Prérequis : Bun >= 1.2 (testé avec Bun 1.4.x), bash.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v bun >/dev/null 2>&1; then
  echo "Erreur : bun est requis (https://bun.sh)." >&2
  exit 1
fi

mkdir -p dist
rm -f dist/cybercheck-linux-x64 dist/cybercheck-linux-arm64 \
      dist/cybercheck-darwin-x64 dist/cybercheck-darwin-arm64 \
      dist/cybercheck-windows-x64.exe dist/SHA256SUMS.txt

echo "→ Vérifications (typecheck + tests)…"
bun run typecheck
bun test

COMMON_FLAGS=(
  --compile
  --no-compile-autoload-dotenv
  --no-compile-autoload-bunfig
  ./src/cli.ts
)

build_target() {
  local target="$1"
  local outfile="$2"
  echo "→ Compilation ${outfile} (${target})…"
  bun build "${COMMON_FLAGS[@]}" --target="$target" --outfile="dist/${outfile}"
}

build_target bun-linux-x64 cybercheck-linux-x64
build_target bun-linux-arm64 cybercheck-linux-arm64
build_target bun-darwin-x64 cybercheck-darwin-x64
build_target bun-darwin-arm64 cybercheck-darwin-arm64
build_target bun-windows-x64 cybercheck-windows-x64.exe

chmod +x dist/cybercheck-linux-x64 dist/cybercheck-linux-arm64 \
         dist/cybercheck-darwin-x64 dist/cybercheck-darwin-arm64

ASSETS="cybercheck-linux-x64 cybercheck-linux-arm64 cybercheck-darwin-x64 cybercheck-darwin-arm64 cybercheck-windows-x64.exe"

echo "→ Calcul de SHA256SUMS.txt…"
(
  cd dist
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum $ASSETS > SHA256SUMS.txt
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 $ASSETS > SHA256SUMS.txt
  elif command -v openssl >/dev/null 2>&1; then
    : > SHA256SUMS.txt
    for asset in $ASSETS; do
      hash="$(openssl dgst -sha256 "$asset" | awk '{print $NF}')"
      printf '%s  %s\n' "$hash" "$asset" >> SHA256SUMS.txt
    done
  else
    echo "Erreur : aucun outil SHA-256 disponible." >&2
    exit 1
  fi
)

echo ""
echo "Binaires générés dans dist/ :"
ls -lh dist
echo ""
cat dist/SHA256SUMS.txt
