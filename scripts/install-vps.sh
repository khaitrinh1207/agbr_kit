#!/usr/bin/env bash
# Copyright 2026 Khai Trinh
# SPDX-License-Identifier: Apache-2.0

# Idempotent Docker Engine + Docker Compose v2 bootstrapper for any Linux VPS.
# Runs safely on Ubuntu, Debian, Amazon Linux 2/2023, RHEL/Rocky/Alma, Fedora, or Alpine.
set -euo pipefail

HOST_LABEL="$(uname -n 2>/dev/null || echo 'unknown')"
echo "[install-vps] Host: ${HOST_LABEL} | $(uname -srm) | CPUs=$(nproc 2>/dev/null || echo '?')"
if command -v free >/dev/null 2>&1; then
  MEM_MB="$(free -m | awk '/^Mem:/ {print $2}')"
  echo "[install-vps] RAM: ${MEM_MB} MiB | Disk free: $(df -h / | awk 'NR==2 {print $4}')"
  if [ -n "$MEM_MB" ] && [ "$MEM_MB" -lt 4096 ]; then
    echo "[install-vps] warning: Host RAM is ${MEM_MB} MiB (<4096 MiB). agbr-kit requires at least 4 GiB RAM." >&2
  fi
fi

if docker info >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
  echo "[install-vps] Docker Engine & Compose already ready: $(docker compose version)"
  exit 0
fi

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    if sudo -n true >/dev/null 2>&1; then
      SUDO="sudo -n"
    elif [ -t 0 ]; then
      SUDO="sudo"
    else
      echo "[install-vps] Non-interactive passwordless sudo is required to install Docker Engine. Run interactively, as root, configure NOPASSWD sudo, or pre-install Docker Engine / Rootless Docker (https://docs.docker.com/engine/security/rootless/) + Compose v2." >&2
      exit 1
    fi
  else
    echo "[install-vps] Need root or sudo to install Docker Engine, or pre-install Rootless Docker (https://docs.docker.com/engine/security/rootless/) + Compose v2." >&2
    exit 1
  fi
fi

has_docker_compose() {
  (docker info >/dev/null 2>&1 && docker compose version >/dev/null 2>&1) ||
    ([ -n "$SUDO" ] && $SUDO docker info >/dev/null 2>&1 && $SUDO docker compose version >/dev/null 2>&1)
}

os_id() {
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    ( . /etc/os-release && printf '%s' "${ID:-}" )
  fi
}

install_compose_cli_plugin() {
  if $SUDO docker compose version >/dev/null 2>&1 || docker compose version >/dev/null 2>&1; then
    return 0
  fi
  echo "[install-vps] Installing Docker Compose v2 CLI plugin..."
  if [ -f /etc/alpine-release ]; then
    $SUDO apk add --no-cache docker-cli-compose
    return 0
  fi
  if command -v apt-get >/dev/null 2>&1; then
    $SUDO apt-get update
    $SUDO apt-get install -y --no-install-recommends docker-compose-plugin ||
      $SUDO apt-get install -y --no-install-recommends docker-compose-v2
    return 0
  fi
  if command -v dnf >/dev/null 2>&1; then
    if $SUDO dnf install -y docker-compose-plugin >/dev/null 2>&1; then
      return 0
    fi
  elif command -v yum >/dev/null 2>&1; then
    if $SUDO yum install -y docker-compose-plugin >/dev/null 2>&1; then
      return 0
    fi
  fi

  # Fallback for Amazon Linux 2/2023 repos without docker-compose-plugin package.
  local arch compose_ver base_url bin_name dest tmp_dir tmp_bin tmp_sha expected_sha actual_sha stage_dest
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) arch="x86_64" ;;
    aarch64|arm64) arch="aarch64" ;;
    *)
      echo "[install-vps] Unsupported architecture for Docker Compose binary: ${arch}" >&2
      return 1
      ;;
  esac
  compose_ver="${DOCKER_COMPOSE_VERSION:-v2.35.1}"
  bin_name="docker-compose-linux-${arch}"
  base_url="https://github.com/docker/compose/releases/download/${compose_ver}"
  dest="/usr/local/lib/docker/cli-plugins/docker-compose"
  tmp_dir="$(mktemp -d)"
  tmp_bin="${tmp_dir}/${bin_name}"
  tmp_sha="${tmp_dir}/${bin_name}.sha256"
  if ! curl -fsSL "${base_url}/${bin_name}" -o "$tmp_bin" || ! curl -fsSL "${base_url}/${bin_name}.sha256" -o "$tmp_sha"; then
    rm -rf "$tmp_dir"
    echo "[install-vps] Failed downloading Docker Compose binary or SHA-256 checksum" >&2
    return 1
  fi
  expected_sha="$(awk '{print $1; exit}' "$tmp_sha" | tr 'A-F' 'a-f' | tr -d '\r')"
  if command -v sha256sum >/dev/null 2>&1; then
    actual_sha="$(sha256sum "$tmp_bin" | awk '{print $1}' | tr 'A-F' 'a-f' | tr -d '\r')"
  elif command -v shasum >/dev/null 2>&1; then
    actual_sha="$(shasum -a 256 "$tmp_bin" | awk '{print $1}' | tr 'A-F' 'a-f' | tr -d '\r')"
  elif command -v openssl >/dev/null 2>&1; then
    actual_sha="$(openssl dgst -sha256 "$tmp_bin" | awk '{print $NF}' | tr 'A-F' 'a-f' | tr -d '\r')"
  else
    actual_sha=""
  fi
  if [ -z "$expected_sha" ] || ! printf '%s\n' "$expected_sha" | grep -Eq '^[0-9a-f]{64}$' || [ -z "$actual_sha" ] || [ "$expected_sha" != "$actual_sha" ]; then
    rm -rf "$tmp_dir"
    echo "[install-vps] SHA-256 verification failed for ${bin_name} (expected=${expected_sha:-missing}, actual=${actual_sha:-missing})" >&2
    return 1
  fi
  $SUDO mkdir -p /usr/local/lib/docker/cli-plugins
  stage_dest="${dest}.tmp.$$"
  if ! $SUDO cp "$tmp_bin" "$stage_dest" || ! $SUDO chmod 0755 "$stage_dest" || ! $SUDO mv -f "$stage_dest" "$dest"; then
    rm -rf "$tmp_dir"
    $SUDO rm -f "$stage_dest" 2>/dev/null || true
    echo "[install-vps] Failed installing Docker Compose plugin to ${dest}" >&2
    return 1
  fi
  rm -rf "$tmp_dir"
}

ensure_tar() {
  if command -v tar >/dev/null 2>&1; then
    return 0
  fi
  echo "[install-vps] Installing tar..."
  if [ -f /etc/alpine-release ]; then
    $SUDO apk add --no-cache tar
  elif command -v apt-get >/dev/null 2>&1; then
    $SUDO apt-get update && $SUDO apt-get install -y --no-install-recommends tar
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y tar
  elif command -v yum >/dev/null 2>&1; then
    $SUDO yum install -y tar
  fi
}

add_user_to_docker_group() {
  if [ "$(id -u)" -eq 0 ] || docker info >/dev/null 2>&1; then
    return 0
  fi
  if ! getent group docker >/dev/null 2>&1; then
    return 0
  fi
  local current_user
  current_user="$(id -un)"
  if command -v usermod >/dev/null 2>&1; then
    if $SUDO usermod -aG docker "$current_user"; then
      echo "[install-vps] Added ${current_user} to 'docker' group. Subsequent SSH sessions will use Docker without sudo."
    fi
  elif command -v addgroup >/dev/null 2>&1; then
    if $SUDO addgroup "$current_user" docker; then
      echo "[install-vps] Added ${current_user} to 'docker' group. Subsequent SSH sessions will use Docker without sudo."
    fi
  fi
}

ensure_tar

if has_docker_compose; then
  add_user_to_docker_group
  echo "[install-vps] Docker Engine & Compose already ready: $($SUDO docker compose version 2>/dev/null || docker compose version)"
  exit 0
fi

OS_ID="$(os_id)"

if ! command -v docker >/dev/null 2>&1; then
  echo "[install-vps] Installing Docker Engine (distro=${OS_ID:-unknown})..."
  if [ -f /etc/alpine-release ]; then
    $SUDO apk add --no-cache docker docker-cli-compose curl bash tar
    $SUDO rc-update add docker default 2>/dev/null || true
    $SUDO service docker start || true
  elif [ "$OS_ID" = "amzn" ]; then
    # Amazon Linux 2/2023 is rejected by get.docker.com; use native dnf/yum first.
    if command -v dnf >/dev/null 2>&1; then
      $SUDO dnf install -y docker tar
    elif command -v yum >/dev/null 2>&1; then
      $SUDO yum install -y docker tar
    else
      echo "[install-vps] Amazon Linux detected but neither dnf nor yum is available." >&2
      exit 1
    fi
  elif command -v curl >/dev/null 2>&1; then
    curl -fsSL https://get.docker.com | $SUDO sh
  elif command -v apt-get >/dev/null 2>&1; then
    $SUDO apt-get update
    $SUDO apt-get install -y --no-install-recommends ca-certificates curl tar docker.io docker-compose-v2
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y tar docker docker-compose-plugin
  else
    echo "[install-vps] Could not find curl, apt-get, dnf, yum, or apk to install Docker." >&2
    exit 1
  fi
fi

if command -v systemctl >/dev/null 2>&1; then
  $SUDO systemctl enable --now docker >/dev/null 2>&1 || true
elif command -v service >/dev/null 2>&1; then
  $SUDO service docker start >/dev/null 2>&1 || true
fi

install_compose_cli_plugin

add_user_to_docker_group

if has_docker_compose; then
  echo "[install-vps] Ready: $($SUDO docker compose version 2>/dev/null || docker compose version)"
  exit 0
fi

echo "[install-vps] Docker Engine or Compose v2 is still unavailable after installation." >&2
exit 1
