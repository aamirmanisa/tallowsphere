#!/usr/bin/env bash
set -euo pipefail

TALLOW_VERSION="1.8.0"
TALLOW_TAG="v${TALLOW_VERSION}"
TALLOW_REPO="aamirmanisa/tallowsphere"
INSTALL_DIR="${TALLOW_INSTALL_DIR:-${HOME}/.local/bin}"

echo "==> Checking Rust toolchain"
command -v rustc >/dev/null 2>&1 || { echo "error: rustc not found on PATH" >&2; exit 1; }
command -v cargo >/dev/null 2>&1 || { echo "error: cargo not found on PATH" >&2; exit 1; }
rustc --version
cargo --version

has_expected_tallow() {
  local bin="$1"
  [[ -x "$bin" ]] || return 1
  local dir
  dir="$(dirname "$bin")"
  [[ -f "${dir}/libtallow.a" ]] || return 1
  "$bin" --version 2>/dev/null | head -n1 | grep -q "^tallow ${TALLOW_VERSION}$"
}

echo "==> Checking tallow ${TALLOW_VERSION}"
EXISTING_TALLOW=""
if command -v tallow >/dev/null 2>&1; then
  EXISTING_TALLOW="$(command -v tallow)"
elif [[ -x "${INSTALL_DIR}/tallow" ]]; then
  EXISTING_TALLOW="${INSTALL_DIR}/tallow"
fi

if [[ -n "$EXISTING_TALLOW" ]] && has_expected_tallow "$EXISTING_TALLOW"; then
  echo "    Already installed: $EXISTING_TALLOW"
  "$EXISTING_TALLOW" --version
  exit 0
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
case "${OS}-${ARCH}" in
  Linux-x86_64)   TARGET="linux-x86_64" ;;
  Linux-aarch64|Linux-arm64) TARGET="linux-aarch64" ;;
  Darwin-arm64|Darwin-aarch64) TARGET="macos-aarch64" ;;
  Darwin-x86_64)  TARGET="macos-x86_64" ;;
  *)
    echo "error: unsupported platform ${OS}-${ARCH}" >&2
    exit 1
    ;;
esac

ASSET="tallow-${TARGET}-${TALLOW_VERSION}.tar.gz"
SUM_ASSET="${ASSET}.sha256"
BASE_URL="https://github.com/${TALLOW_REPO}/releases/download/${TALLOW_TAG}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "==> Downloading ${ASSET} and ${SUM_ASSET} from ${TALLOW_REPO}@${TALLOW_TAG}"
if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  gh release download "$TALLOW_TAG" \
    --repo "$TALLOW_REPO" \
    --pattern "$ASSET" \
    --pattern "$SUM_ASSET" \
    --dir "$TMP_DIR"
else
  curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
  curl -fsSL "${BASE_URL}/${SUM_ASSET}" -o "${TMP_DIR}/${SUM_ASSET}"
fi

echo "==> Verifying SHA-256 checksum"
(
  cd "$TMP_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$SUM_ASSET"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "$SUM_ASSET"
  else
    echo "error: neither sha256sum nor shasum found" >&2
    exit 1
  fi
)

echo "==> Installing tallow ${TALLOW_VERSION} into ${INSTALL_DIR}"
mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ASSET}" -C "$TMP_DIR" tallow libtallow.a
install -m 0755 "${TMP_DIR}/tallow" "${INSTALL_DIR}/tallow"
install -m 0644 "${TMP_DIR}/libtallow.a" "${INSTALL_DIR}/libtallow.a"
chmod +x "${INSTALL_DIR}/tallow"

"${INSTALL_DIR}/tallow" --version
echo "==> Done (ensure ${INSTALL_DIR} is on PATH)"
