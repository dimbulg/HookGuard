#!/usr/bin/env sh
# Universal HookGuard CLI installer (macOS & Linux, amd64 & arm64) with SHA-256 verification.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/dimbulg/HookGuard/main/scripts/install.sh | sh
#   HOOKGUARD_VERSION=v0.3.0 sh scripts/install.sh
set -eu

REPO="${HOOKGUARD_REPO:-dimbulg/HookGuard}"
VERSION="${HOOKGUARD_VERSION:-latest}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "hookguard installer: required command '$1' not found" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar

OS_RAW="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$OS_RAW" in
  darwin) OS="darwin" ;;
  linux) OS="linux" ;;
  *)
    echo "hookguard installer: unsupported OS '$OS_RAW' (download binaries from https://github.com/${REPO}/releases)" >&2
    exit 1
    ;;
esac

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "hookguard installer: unsupported architecture '$ARCH_RAW'" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "$TAG" ]; then
    echo "hookguard installer: failed to resolve latest release tag from GitHub" >&2
    exit 1
  fi
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *) TAG="v$VERSION" ;;
  esac
fi

VER_NO_V="${TAG#v}"
ARCHIVE="hookguard_${VER_NO_V}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

echo "Downloading hookguard ${TAG} (${OS}/${ARCH})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

EXPECTED_SHA="$(awk -v file="$ARCHIVE" '$2 == file { print $1; exit }' "${TMP_DIR}/checksums.txt")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "hookguard installer: checksum entry for ${ARCHIVE} not found in checksums.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
else
  echo "hookguard installer: neither sha256sum nor shasum found for verification" >&2
  exit 1
fi

if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "hookguard installer: SHA-256 checksum mismatch!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"

if [ -n "${HOOKGUARD_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$HOOKGUARD_INSTALL_DIR"
elif [ -w "/usr/local/bin" ]; then
  INSTALL_DIR="/usr/local/bin"
else
  INSTALL_DIR="${HOME}/.local/bin"
fi

mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/hookguard" "${INSTALL_DIR}/hookguard"

echo "Installed hookguard ${TAG} to ${INSTALL_DIR}/hookguard (SHA-256 verified)."
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo "Try it in 5 seconds (Zero-GC Rust binary, zero Docker required):"
echo "  hookguard dev --public --forward http://localhost:4000/webhooks --provider stripe --secret whsec_local"
echo "  hookguard bench && hookguard bench --chaos"
