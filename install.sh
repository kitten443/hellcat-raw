#!/usr/bin/env bash
#
# hellcat-raw installer / updater for Linux.
#
# The raw client is self-contained: it does NOT need or install Xray.
# It either builds this checkout with Go 1.26+ or downloads a prebuilt release
# binary for amd64/arm64.
#
# Usage:
#   sudo ./install.sh                 # build this checkout, system-wide
#   ./install.sh --user               # build, install to ~/.local/bin
#   sudo ./install.sh --prebuilt      # download latest release, no Go needed
#   curl -fsSL https://raw.githubusercontent.com/kitten443/hellcat-raw/main/install.sh | sudo bash
#   sudo ./install.sh --prefix /opt   # install to /opt/bin
#   sudo ./install.sh --no-deps       # do not install Go/tools
#   sudo ./install.sh --prebuilt --version v0.8.1
#
set -euo pipefail

BIN_NAME="hellcat-raw"
REPO_SLUG="kitten443/hellcat-raw"
GO_MIN_MAJOR=1
GO_MIN_MINOR=26
GO_FALLBACK="go1.26.0"

# Resolve the checkout directory. When this script is piped from curl there is
# no checkout, so prebuilt release mode is selected automatically.
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
REPO_OK=0
if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/go.mod" && -d "$SCRIPT_DIR/cmd/hellcat-raw" ]]; then
  REPO_OK=1
fi

INSTALL_DEPS=1
USE_PREBUILT=0
USER_MODE=0
PREFIX="/usr/local"
RELEASE_VERSION=""
GO_VERSION="${GO_VERSION:-}"

usage() {
  sed -n '3,17p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) USER_MODE=1; shift ;;
    --prefix) PREFIX="${2:?--prefix requires a path}"; shift 2 ;;
    --prebuilt|--release) USE_PREBUILT=1; shift ;;
    --no-deps) INSTALL_DEPS=0; shift ;;
    --version) RELEASE_VERSION="${2:?--version requires a tag}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ "$REPO_OK" -eq 0 ]]; then
  USE_PREBUILT=1
fi

log()  { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

[[ "$(uname -s)" == "Linux" ]] || die "This installer targets Linux (detected $(uname -s))."

if [[ "$(id -u)" -eq 0 ]]; then
  SUDO=""
elif [[ "$USER_MODE" -eq 1 ]]; then
  SUDO=""
elif command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
else
  die "Root or sudo is required; re-run with --user for a user-local install."
fi

run_root() {
  if [[ -n "$SUDO" ]]; then "$SUDO" "$@"; else "$@"; fi
}

if [[ "$USER_MODE" -eq 1 ]]; then
  [[ -n "${HOME:-}" ]] || die "--user requires HOME"
  BIN_DIR="$HOME/.local/bin"
  GO_PARENT="$HOME/.local"
else
  BIN_DIR="$PREFIX/bin"
  GO_PARENT="$PREFIX"
fi

case "$(uname -m)" in
  x86_64|amd64)  GO_ARCH="amd64"; PREBUILT_ASSET="hellcat-raw" ;;
  aarch64|arm64) GO_ARCH="arm64"; PREBUILT_ASSET="hellcat-raw-linux-arm64" ;;
  armv7l|armv6l) GO_ARCH="armv6l"; PREBUILT_ASSET="" ;;
  i686|i386)     GO_ARCH="386";   PREBUILT_ASSET="" ;;
  *) die "Unsupported architecture: $(uname -m)" ;;
esac

if [[ "$USE_PREBUILT" -eq 1 && -z "$PREBUILT_ASSET" ]]; then
  die "No prebuilt release binary for $(uname -m). Clone the repository and build with ./install.sh --no-deps (or install Go 1.26+ and run ./install.sh)."
fi

download() {
  local url="$1" out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 15 -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --tries=3 --timeout=15 -O "$out" "$url"
  else
    die "curl or wget is required"
  fi
}

install_packages() {
  [[ $# -eq 0 ]] && return 0
  if [[ "$USER_MODE" -eq 1 && "$(id -u)" -ne 0 ]]; then
    die "Missing required tools ($*). Install them as root or re-run from a full checkout without --no-deps."
  fi
  if command -v apt-get >/dev/null 2>&1; then
    run_root apt-get update -qq
    run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  elif command -v dnf >/dev/null 2>&1; then
    run_root dnf install -y "$@"
  elif command -v yum >/dev/null 2>&1; then
    run_root yum install -y "$@"
  elif command -v apk >/dev/null 2>&1; then
    run_root apk add --no-cache "$@"
  else
    die "No supported package manager found; please install manually: $*"
  fi
}

install_deps() {
  local needed=()
  command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || needed+=("curl")
  if [[ "$USE_PREBUILT" -eq 0 ]]; then
    command -v tar >/dev/null 2>&1 || needed+=("tar")
  fi
  if [[ ${#needed[@]} -gt 0 ]]; then
    [[ "$INSTALL_DEPS" -eq 1 ]] || die "Missing required tools: ${needed[*]} (or run without --no-deps)"
    log "Installing required tools: ${needed[*]}"
    install_packages "${needed[@]}"
  fi
}

go_version_ok() {
  local bin="$1" major="" minor=""
  read -r major minor < <("$bin" env GOVERSION 2>/dev/null | sed -E 's/^go([0-9]+)\.([0-9]+).*/\1 \2/' || true)
  [[ -n "$major" && -n "$minor" ]] || return 1
  if [[ "$major" -gt "$GO_MIN_MAJOR" ]]; then return 0; fi
  if [[ "$major" -eq "$GO_MIN_MAJOR" && "$minor" -ge "$GO_MIN_MINOR" ]]; then return 0; fi
  return 1
}

install_go() {
  local go_bin=""
  if command -v go >/dev/null 2>&1 && go_version_ok "$(command -v go)"; then
    GO_BIN="$(command -v go)"
    log "Using Go $("$GO_BIN" version | awk '{print $3}')"
    return 0
  fi
  [[ "$INSTALL_DEPS" -eq 1 ]] || die "Go $GO_MIN_MAJOR.$GO_MIN_MINOR+ is required but not installed (or run without --no-deps)."
  if [[ -n "$GO_VERSION" ]]; then
    [[ "$GO_VERSION" == go* ]] || GO_VERSION="go$GO_VERSION"
  else
    GO_VERSION="$(curl -fsSL --max-time 15 'https://go.dev/VERSION?m=text' 2>/dev/null | head -n1 || true)"
    if [[ -z "$GO_VERSION" ]]; then
      if command -v wget >/dev/null 2>&1; then
        GO_VERSION="$(wget -qO- --timeout=15 'https://go.dev/VERSION?m=text' 2>/dev/null | head -n1 || true)"
      fi
    fi
    [[ -n "$GO_VERSION" ]] || GO_VERSION="$GO_FALLBACK"
    [[ "$GO_VERSION" == go* ]] || GO_VERSION="go$GO_VERSION"
  fi
  log "Installing $GO_VERSION for linux-$GO_ARCH into $GO_PARENT/go"
  local tmp_go
  tmp_go="$(mktemp)"
  download "https://go.dev/dl/${GO_VERSION}.linux-${GO_ARCH}.tar.gz" "$tmp_go"
  run_root rm -rf "$GO_PARENT/go"
  run_root tar -C "$GO_PARENT" -xzf "$tmp_go"
  rm -f "$tmp_go"
  GO_BIN="$GO_PARENT/go/bin/go"
  [[ -x "$GO_BIN" ]] || die "Go installation failed"
  log "Using $("$GO_BIN" version | awk '{print $3}')"
}

install_prebuilt() {
  local tag="$RELEASE_VERSION" tmp_dir checksum_ok=0
  if [[ -z "$tag" ]]; then
    tag="$(download_stdout "https://api.github.com/repos/${REPO_SLUG}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1 || true)"
    if [[ -z "$tag" ]]; then
      tag="$(download_stdout_redirect "https://github.com/${REPO_SLUG}/releases/latest")"
    fi
  fi
  [[ -n "$tag" ]] || die "Could not determine the latest release tag; pass --version vX.Y.Z"
  [[ "$tag" == v* ]] || tag="v$tag"

  log "Downloading hellcat-raw $tag ($PREBUILT_ASSET)"
  tmp_dir="$(mktemp -d)"
  local asset_url="https://github.com/${REPO_SLUG}/releases/download/${tag}/${PREBUILT_ASSET}"
  download "$asset_url" "$tmp_dir/$BIN_NAME"
  chmod +x "$tmp_dir/$BIN_NAME"

  # Verify SHA256SUMS when available; do not fail on minimal systems without a checksum tool.
  if download "https://github.com/${REPO_SLUG}/releases/download/${tag}/SHA256SUMS" "$tmp_dir/SHA256SUMS" 2>/dev/null; then
    local expected=""
    expected="$(awk -v a="$PREBUILT_ASSET" '$2==a {print $1}' "$tmp_dir/SHA256SUMS" | head -n1 || true)"
    if [[ -n "$expected" ]]; then
      local actual=""
      if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$tmp_dir/$BIN_NAME" | awk '{print $1}')"
      elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$tmp_dir/$BIN_NAME" | awk '{print $1}')"
      fi
      if [[ -n "$actual" && "$actual" != "$expected" ]]; then
        rm -rf "$tmp_dir"
        die "SHA256 mismatch for $PREBUILT_ASSET"
      fi
      [[ -n "$actual" ]] && checksum_ok=1
    fi
  fi
  [[ "$checksum_ok" -eq 1 ]] || warn "SHA256SUMS not verified (release asset or checksum tool missing)"
  run_root install -d -m 0755 "$BIN_DIR"
  run_root install -m 0755 "$tmp_dir/$BIN_NAME" "$BIN_DIR/$BIN_NAME"
  rm -rf "$tmp_dir"
  log "Installed $BIN_DIR/$BIN_NAME ($tag)"
}

download_stdout() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 15 "$1"
  else
    wget -qO- --timeout=15 "$1"
  fi
}

download_stdout_redirect() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSLI -o /dev/null -w '%{url_effective}' "$1"
  else
    wget --spider --server-response "$1" 2>&1 | awk '/^  Location:/{print $2}' | tail -n1
  fi
}

install_from_source() {
  local version="$RELEASE_VERSION" tmp_bin
  if [[ -z "$version" ]]; then
    if command -v git >/dev/null 2>&1; then
      version="$(git -C "$SCRIPT_DIR" describe --tags --always --dirty 2>/dev/null || true)"
    fi
    [[ -n "$version" ]] || version="dev"
  fi
  log "Building hellcat-raw $version from $SCRIPT_DIR"
  tmp_bin="$(mktemp)"
  (
    cd "$SCRIPT_DIR"
    CGO_ENABLED=0 "$GO_BIN" build -trimpath -ldflags "-s -w -X main.version=$version" -o "$tmp_bin" ./cmd/hellcat-raw
  )
  run_root install -d -m 0755 "$BIN_DIR"
  run_root install -m 0755 "$tmp_bin" "$BIN_DIR/$BIN_NAME"
  rm -f "$tmp_bin"
  log "Installed $BIN_DIR/$BIN_NAME ($version)"
}

install_deps
if [[ "$USE_PREBUILT" -eq 1 ]]; then
  install_prebuilt
else
  install_go
  install_from_source
fi

if ! command -v "$BIN_NAME" >/dev/null 2>&1; then
  warn "$BIN_NAME is not in PATH. Add $BIN_DIR to PATH:"
  printf '    export PATH="%s:$PATH"\n' "$BIN_DIR"
fi

print_version=""
if [[ -x "$BIN_DIR/$BIN_NAME" ]]; then
  print_version="$("$BIN_DIR/$BIN_NAME" --version 2>/dev/null || true)"
fi

cat <<EOF

Done.${print_version:+ ($print_version)}

No Xray binary is required by hellcat-raw: protocols are implemented in Go.

Quick start:
  $BIN_NAME --version
  $BIN_NAME -url 'vless://UUID@example.com:443?security=tls&sni=example.com#node' -clients 50 -duration 30s
  $BIN_NAME -url 'vless://UUID@example.com:443?security=reality&pbk=PUBLIC_KEY&sni=example.com#node' -clients 50 -duration 30s
  $BIN_NAME -list links.txt -proxy 'socks5://user:pass@proxy:1080' -clients 100 -duration 60s

Docs:
  https://github.com/${REPO_SLUG}
  https://github.com/${REPO_SLUG}/blob/main/README.ru.md
EOF
