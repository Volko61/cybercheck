#!/bin/sh
# CyberCheck — installateur macOS / Linux
# Usage :
#   curl -fsSL https://raw.githubusercontent.com/Volko61/cybercheck/main/scripts/install.sh | sh
# Variables optionnelles :
#   CYBERCHECK_REPO=votre-compte/votre-depot (par défaut : Volko61/cybercheck)
#   CYBERCHECK_VERSION=v1.0.0                (par défaut : dernière version publiée)
#   CYBERCHECK_INSTALL_DIR=~/.local/bin      (répertoire d'installation)

set -eu

REPO="${CYBERCHECK_REPO:-Volko61/cybercheck}"
VERSION="${CYBERCHECK_VERSION:-}"
INSTALL_DIR="${CYBERCHECK_INSTALL_DIR:-$HOME/.local/bin}"
BINARY_NAME="cybercheck"

info() { printf '  %s\n' "$*"; }
fail() { printf 'Erreur : %s\n' "$*" >&2; exit 1; }

# Détection de l'OS et de l'architecture
OS_RAW="$(uname -s)"
case "$OS_RAW" in
  Linux) OS="linux" ;;
  Darwin) OS="darwin" ;;
  *) fail "système non pris en charge : $OS_RAW (Linux et macOS uniquement ; sur Windows utilisez scripts/install.ps1 ou le .exe)." ;;
esac

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="x64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) fail "architecture non prise en charge : $ARCH_RAW (x64 et arm64 uniquement)." ;;
esac

ASSET="cybercheck-${OS}-${ARCH}"
if [ -n "$VERSION" ]; then
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
else
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
fi
ASSET_URL="${BASE_URL}/${ASSET}"
SUMS_URL="${BASE_URL}/SHA256SUMS.txt"

if command -v curl >/dev/null 2>&1; then
  download() {
    curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --connect-timeout 15 "$1" -o "$2"
  }
elif command -v wget >/dev/null 2>&1; then
  download() {
    wget -q --https-only --timeout=20 --tries=2 "$1" -O "$2"
  }
else
  fail "curl ou wget est requis pour télécharger CyberCheck."
fi

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t cybercheck)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT INT TERM

info "Téléchargement de ${ASSET}…"
download "$ASSET_URL" "$TMP_DIR/$ASSET" || fail "impossible de télécharger ${ASSET_URL}. Vérifiez le dépôt, la version et votre connexion."
download "$SUMS_URL" "$TMP_DIR/SHA256SUMS.txt" || fail "impossible de télécharger les sommes de contrôle ${SUMS_URL}."

EXPECTED="$(awk -v name="$ASSET" '{file=$2; sub(/^\*/, "", file); if (file==name) {print $1; exit}}' "$TMP_DIR/SHA256SUMS.txt")"
[ -n "$EXPECTED" ] || fail "somme SHA-256 absente de SHA256SUMS.txt pour ${ASSET}."

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$TMP_DIR/$ASSET" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "$TMP_DIR/$ASSET" | awk '{print $1}')"
elif command -v openssl >/dev/null 2>&1; then
  ACTUAL="$(openssl dgst -sha256 "$TMP_DIR/$ASSET" | awk '{print $NF}')"
else
  fail "aucun outil SHA-256 disponible (sha256sum, shasum ou openssl)."
fi

EXPECTED_LC="$(printf '%s' "$EXPECTED" | tr 'A-F' 'a-f')"
ACTUAL_LC="$(printf '%s' "$ACTUAL" | tr 'A-F' 'a-f')"
[ "$EXPECTED_LC" = "$ACTUAL_LC" ] || fail "somme SHA-256 invalide pour ${ASSET} (téléchargement altéré ou incomplet)."
info "Somme SHA-256 vérifiée."

mkdir -p "$INSTALL_DIR" || fail "impossible de créer ${INSTALL_DIR}."
DEST="${INSTALL_DIR}/${BINARY_NAME}"
cp "$TMP_DIR/$ASSET" "$DEST.new"
chmod 755 "$DEST.new"
mv -f "$DEST.new" "$DEST"
if [ "$OS" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$DEST" 2>/dev/null || true
fi

"$DEST" --version >/dev/null 2>&1 || fail "le binaire installé ne s'exécute pas correctement (architecture incompatible ?)."

printf '\nCyberCheck est installé : %s\n' "$DEST"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf '\nAjoutez le répertoire à votre PATH :\n'
    printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
    printf 'Puis ajoutez cette ligne à ~/.bashrc, ~/.zshrc ou ~/.profile.\n'
    ;;
esac
printf '\nLancez : cybercheck\n'
printf 'Au premier lancement sans clé, CyberCheck ouvre cheapllm.shop pour autoriser l'\''analyse IA en un clic.\n'
