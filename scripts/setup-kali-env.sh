#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# Kali/Debian environment setup for building and checking Aegis.
# Installs missing system libraries, rustup, the Rust toolchain pinned by
# rust-toolchain.toml, Node.js and the CI verification binaries. Everything it
# downloads is an exact version checked against a SHA-256 pinned here, and
# nothing is piped into a shell. Tools that are already installed are kept, so
# the result is reproducible on a machine that lacks them; the versions in use
# are printed at the end.
set -euo pipefail

repo=$(dirname "$(dirname "$(readlink -f "$0")")")
cd "$repo" || exit 1

log() {
  echo "[setup-kali-env] $*"
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

# Check available disk space (building Tauri + Rust + Node needs ~4-6 GiB).
avail_kb=$(df -Pk "$repo" | awk 'NR==2 {print $4}')
log "Available disk space at $repo: $((avail_kb / 1024)) MiB"
if ((avail_kb < 3145728)); then
  log "WARNING: Less than 3 GiB free at $repo. Set CARGO_TARGET_DIR to a larger filesystem (e.g. /tmp/aegis-target) or free disk space before full Tauri builds."
fi

APT_PACKAGES=(
  build-essential
  pkg-config
  libssl-dev
  libsqlite3-dev
  libwebkit2gtk-4.1-dev
  libgtk-3-dev
  libsoup-3.0-dev
  libjavascriptcoregtk-4.1-dev
  libxdo-dev
  libayatana-appindicator3-dev
  librsvg2-dev
  cmake
  curl
  wget
  git
  shellcheck
  lintian
  bubblewrap
  xdg-dbus-proxy
  chromium
  firefox-esr
  libnss3-tools
)

missing_pkgs=()
for pkg in "${APT_PACKAGES[@]}"; do
  if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
    missing_pkgs+=("$pkg")
  fi
done

if ((${#missing_pkgs[@]} > 0)); then
  log "Missing apt packages (${#missing_pkgs[@]}): ${missing_pkgs[*]}"
  if [[ $(id -u) -eq 0 ]]; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing_pkgs[@]}"
  elif need_cmd sudo; then
    sudo apt-get update
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing_pkgs[@]}"
  else
    echo "setup-kali-env: root or sudo required to install apt packages" >&2
    exit 1
  fi
else
  log "All required apt packages are already installed."
fi

# rustup, pinned. rustup-init publishes a SHA-256 beside each release; the
# value below was checked against it on 20 Dec 2026. rustup then verifies the
# toolchain that rust-toolchain.toml names.
RUSTUP_VERSION=1.29.4
RUSTUP_SHA256=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
if ! need_cmd rustup; then
  log "Installing rustup $RUSTUP_VERSION..."
  tmp_rustup=$(mktemp -d)
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$tmp_rustup/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/x86_64-unknown-linux-gnu/rustup-init"
  printf '%s  %s\n' "$RUSTUP_SHA256" "$tmp_rustup/rustup-init" | sha256sum -c -
  chmod 0755 "$tmp_rustup/rustup-init"
  "$tmp_rustup/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none
  rm -rf "$tmp_rustup"
  export PATH="$HOME/.cargo/bin:$PATH"
fi

log "Ensuring pinned Rust toolchain from rust-toolchain.toml is installed..."
rustup show active-toolchain >/dev/null 2>&1 || rustup toolchain install

# Node.js, pinned. The SHA-256 below is the one in the release's
# SHASUMS256.txt, whose signature was verified on 20 Dec 2026 against the
# Node.js release keys (signed by key 5BE8A3F6C8A5C01D106C0AD820B1A390B168D356).
NODE_VERSION=24.24.0
NODE_SHA256=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
node_ok=0
if need_cmd node; then
  node_major=$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)
  if ((node_major >= 24)); then
    node_ok=1
    log "Node.js $(node --version) already installed (pinned version is v$NODE_VERSION)."
  fi
fi

if ((node_ok == 0)); then
  log "Installing Node.js v$NODE_VERSION to $HOME/.local/node..."
  tmp_node=$(mktemp -d)
  node_tar="node-v$NODE_VERSION-linux-x64.tar.xz"
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$tmp_node/$node_tar" \
    "https://nodejs.org/dist/v$NODE_VERSION/$node_tar"
  printf '%s  %s\n' "$NODE_SHA256" "$tmp_node/$node_tar" | sha256sum -c -
  mkdir -p "$HOME/.local"
  rm -rf "$HOME/.local/node"
  tar -xJf "$tmp_node/$node_tar" -C "$tmp_node"
  mv "$tmp_node/${node_tar%.tar.xz}" "$HOME/.local/node"
  rm -rf "$tmp_node"
  mkdir -p "$HOME/.local/bin"
  ln -sf "$HOME/.local/node/bin/node" "$HOME/.local/bin/node"
  ln -sf "$HOME/.local/node/bin/npm" "$HOME/.local/bin/npm"
  ln -sf "$HOME/.local/node/bin/npx" "$HOME/.local/bin/npx"
  export PATH="$HOME/.local/bin:$PATH"
fi

# Verification binaries matching .github/workflows/ci.yml
bin_dir="$HOME/.local/bin"
mkdir -p "$bin_dir"

install_tarball() {
  local bin=$1 url=$2 sha=$3
  if need_cmd "$bin" || [[ -x "$bin_dir/$bin" ]]; then
    log "$bin already installed."
    return 0
  fi
  local tmp archive unpack found
  tmp=$(mktemp -d)
  archive="$tmp/${bin}.tar.gz"
  unpack="$tmp/unpack"
  log "Installing $bin..."
  curl -fsSL --retry 3 -o "$archive" "$url"
  printf '%s  %s\n' "$sha" "$archive" | sha256sum -c -
  mkdir -p "$unpack"
  tar -xzf "$archive" -C "$unpack"
  found=$(find "$unpack" -type f -name "$bin" -print -quit)
  if [[ -z $found ]]; then
    rm -rf "$tmp"
    echo "setup-kali-env: binary $bin not found in archive" >&2
    exit 1
  fi
  install -m755 "$found" "$bin_dir/$bin"
  rm -rf "$tmp"
}

install_tarball cargo-deny \
  "https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz" \
  "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c"

install_tarball cargo-audit \
  "https://github.com/rustsec/rustsec/releases/download/cargo-audit%2Fv0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz" \
  "4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811"

install_tarball gitleaks \
  "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz" \
  "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"

log "Environment verification:"
rustc --version
cargo --version
node --version
npm --version
shellcheck --version | head -n 2
gitleaks version
cargo deny --version
cargo audit --version
log "Done. Ensure $HOME/.cargo/bin and $HOME/.local/bin are on PATH."
