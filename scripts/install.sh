#!/bin/sh
# Copyright 2026 Khai Trinh
# SPDX-License-Identifier: Apache-2.0

# Universal one-line installer for agbr-kit CLI (Linux & macOS, amd64 & arm64).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.sh | sh
#   AGBR_VERSION=v1.0.0 curl -fsSL https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.sh | AGBR_NO_MODIFY_PATH=1 sh
set -eu

REPO="khaitrinh1207/agbr_kit"
VERSION="${AGBR_VERSION:-latest}"

detect_os() {
  case "$(uname -s)" in
    Linux)  echo "linux" ;;
    Darwin) echo "darwin" ;;
    *)
      echo "error: unsupported OS: $(uname -s) (download Windows binary from https://github.com/${REPO}/releases)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)  echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "error: unsupported CPU architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
}

download_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "error: neither curl nor wget is installed" >&2
    exit 1
  fi
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}' | tr 'A-F' 'a-f'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}' | tr 'A-F' 'a-f'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print $NF}' | tr 'A-F' 'a-f'
  else
    echo ""
  fi
}

canon_dir() {
  (cd "$1" 2>/dev/null && pwd -P) || printf '%s' "$1"
}

check_dir_writable() {
  dir="$1"
  if [ -e "$dir" ] && [ ! -d "$dir" ]; then
    echo "error: INSTALL_DIR (${dir}) exists and is not a directory" >&2
    exit 1
  fi
  if [ "$(id -u)" -eq 0 ]; then
    return 0
  fi
  probe="$dir"
  while [ ! -e "$probe" ]; do
    parent="$(dirname "$probe")"
    if [ "$parent" = "$probe" ]; then
      break
    fi
    probe="$parent"
  done
  if [ ! -d "$probe" ] || [ ! -w "$probe" ]; then
    echo "error: cannot write to ${dir} (permission denied)." >&2
    echo "Hint: omit INSTALL_DIR to install into ${HOME:-~}/.local/bin without sudo, or re-run with sudo for a system-wide install." >&2
    exit 1
  fi
}

shell_rc_file() {
  case "${SHELL:-}" in
    */zsh) echo "${ZDOTDIR:-$HOME}/.zshrc" ;;
    */bash)
      # macOS terminals start login shells, which do not read .bashrc.
      if [ "$OS" != "darwin" ]; then
        echo "${HOME}/.bashrc"
      elif [ -e "${HOME}/.bash_profile" ]; then
        echo "${HOME}/.bash_profile"
      else
        echo "${HOME}/.profile"
      fi
      ;;
  esac
}

# Adds ~/.local/bin to the PATH of future bash or zsh terminals.
persist_path() {
  rc="$(shell_rc_file)"
  [ -n "$rc" ] || return 1
  # shellcheck disable=SC2016 # expanded by the user's shell, not here
  line='export PATH="$HOME/.local/bin:$PATH"'
  if ! grep -qxF "$line" "$rc" 2>/dev/null; then
    if ! printf '\n# Added by the agbr-kit installer\n%s\n' "$line" 2>/dev/null >>"$rc"; then
      echo "Note: could not update ${rc}."
      return 1
    fi
  fi
  echo "PATH is set in ${rc}; new terminals will find agbr."
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
ASSET="agbr-kit-${OS}-${ARCH}"

TARGET_DIR="${INSTALL_DIR:-}"
if [ -z "$TARGET_DIR" ]; then
  if [ "$(id -u)" -eq 0 ] || { [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ] && { [ ! -e "/usr/local/bin/agbr" ] || [ -w "/usr/local/bin/agbr" ]; }; }; then
    TARGET_DIR="/usr/local/bin"
  else
    if [ -z "${HOME:-}" ]; then
      echo "error: HOME is not set; specify INSTALL_DIR=<writable-dir>" >&2
      exit 1
    fi
    TARGET_DIR="${HOME}/.local/bin"
  fi
fi

# Normalize trailing slashes unless TARGET_DIR is "/".
while [ "$TARGET_DIR" != "/" ]; do
  case "$TARGET_DIR" in
    */) TARGET_DIR="${TARGET_DIR%/}" ;;
    *) break ;;
  esac
done

check_dir_writable "$TARGET_DIR"

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
STAGE_BIN=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [ -n "$STAGE_BIN" ]; then
    rm -f "$STAGE_BIN"
  fi
}
trap cleanup EXIT

BIN_TMP="${TMP_DIR}/${ASSET}"
SUMS_TMP="${TMP_DIR}/SHA256SUMS.txt"

echo "Downloading ${ASSET} (${VERSION})..."
download_file "${BASE_URL}/${ASSET}" "$BIN_TMP"
download_file "${BASE_URL}/SHA256SUMS.txt" "$SUMS_TMP"

EXPECTED_SHA="$(tr -d '\r' < "$SUMS_TMP" | awk -v name="$ASSET" '$2 == name || $2 == "*"name || $2 == "./"name || $2 == "*./"name {print $1; exit}' | tr 'A-F' 'a-f')"
if [ -z "$EXPECTED_SHA" ] || ! printf '%s\n' "$EXPECTED_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "error: valid SHA-256 checksum for ${ASSET} not found in SHA256SUMS.txt; refusing unverified install" >&2
  exit 1
fi
ACTUAL_SHA="$(sha256_file "$BIN_TMP")"
if [ -z "$ACTUAL_SHA" ]; then
  echo "error: no SHA-256 tool found (need sha256sum, shasum, or openssl); refusing unverified install" >&2
  exit 1
fi
if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "error: SHA-256 checksum mismatch for ${ASSET}" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "Verified SHA-256: ${ACTUAL_SHA}"

chmod 0755 "$BIN_TMP"

if [ ! -d "$TARGET_DIR" ]; then
  if ! mkdir -p "$TARGET_DIR" 2>/dev/null; then
    echo "error: cannot create directory ${TARGET_DIR} (permission denied)." >&2
    echo "Hint: omit INSTALL_DIR to install into ${HOME:-~}/.local/bin without sudo, or re-run with sudo for a system-wide install." >&2
    exit 1
  fi
fi

STAGE_BIN="${TARGET_DIR}/.agbr.tmp.$$"
if ! cp "$BIN_TMP" "$STAGE_BIN" 2>/dev/null; then
  echo "error: failed to write into ${TARGET_DIR} (permission denied)." >&2
  echo "Hint: omit INSTALL_DIR to install into ${HOME:-~}/.local/bin without sudo, or re-run with sudo for a system-wide install." >&2
  exit 1
fi
chmod 0755 "$STAGE_BIN"
if ! mv -f "$STAGE_BIN" "${TARGET_DIR}/agbr" 2>/dev/null; then
  rm -f "$STAGE_BIN"
  STAGE_BIN=""
  echo "error: failed to replace ${TARGET_DIR}/agbr (permission denied)." >&2
  echo "Hint: remove the existing root-owned binary or omit INSTALL_DIR to install into ${HOME:-~}/.local/bin without sudo." >&2
  exit 1
fi
STAGE_BIN=""

INSTALLED_BIN="${TARGET_DIR}/agbr"
echo "Installed: ${INSTALLED_BIN}"
"${INSTALLED_BIN}" version || true

IN_PATH=0
case ":${PATH:-}:" in
  *":${TARGET_DIR}:"*|*":${TARGET_DIR}/:"*) IN_PATH=1 ;;
esac

RESOLVED_BIN="$(command -v agbr 2>/dev/null || true)"
SHADOWED=0
case "$RESOLVED_BIN" in
  /*)
    INSTALLED_CANON="$(canon_dir "$TARGET_DIR")/agbr"
    RESOLVED_CANON="$(canon_dir "$(dirname "$RESOLVED_BIN")")/$(basename "$RESOLVED_BIN")"
    if [ "$RESOLVED_CANON" = "$INSTALLED_CANON" ]; then
      IN_PATH=1
    else
      SHADOWED=1
    fi
    ;;
esac

if [ "$SHADOWED" -eq 1 ]; then
  echo "Warning: ${RESOLVED_BIN} appears earlier in your PATH and shadows ${INSTALLED_BIN}." >&2
  echo "  Remove the older binary (e.g. sudo rm -f \"${RESOLVED_BIN}\") or place ${TARGET_DIR} earlier in PATH." >&2
fi

# Printed last so the command to copy is the final thing on screen.
if [ "$IN_PATH" -eq 0 ]; then
  echo
  PERSISTED=0
  if [ "${AGBR_NO_MODIFY_PATH:-0}" != "1" ] && [ "$TARGET_DIR" = "${HOME:-}/.local/bin" ] && persist_path; then
    PERSISTED=1
  fi
  echo "To use agbr in THIS terminal, run:"
  echo
  echo "  export PATH=\"${TARGET_DIR}:\$PATH\""
  echo
  if [ "$PERSISTED" -eq 0 ]; then
    echo "To keep it, add that line to your shell config."
  fi
fi
