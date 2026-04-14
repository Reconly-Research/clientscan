#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$PROJECT_DIR/bin"
BIN_PATH="$BIN_DIR/clientscan"
OUT_DIR_DEFAULT="$PROJECT_DIR/out"

GREEN="\033[0;32m"
YELLOW="\033[1;33m"
RED="\033[0;31m"
BLUE="\033[0;34m"
NC="\033[0m"

log_info() { printf "${BLUE}[INFO]${NC} %s\n" "$1"; }
log_ok() { printf "${GREEN}[OK]${NC} %s\n" "$1"; }
log_warn() { printf "${YELLOW}[WARN]${NC} %s\n" "$1"; }
log_err() { printf "${RED}[ERROR]${NC} %s\n" "$1"; }

have_cmd() { command -v "$1" >/dev/null 2>&1; }

ask_yes_no() {
  local prompt="$1"
  local default_yes="${2:-yes}"
  local answer

  if [[ "$default_yes" == "yes" ]]; then
    read -r -p "$prompt [Y/n]: " answer || true
    answer="${answer:-Y}"
  else
    read -r -p "$prompt [y/N]: " answer || true
    answer="${answer:-N}"
  fi

  case "$answer" in
    Y|y|Yes|yes) return 0 ;;
    *) return 1 ;;
  esac
}

ensure_go() {
  if have_cmd go; then
    log_ok "Go is installed: $(go version)"
    return 0
  fi

  log_warn "Go 1.22+ is required but not installed."
  if have_cmd brew; then
    if ask_yes_no "Install Go via Homebrew now?" yes; then
      brew install go
      log_ok "Go installed via Homebrew."
      return 0
    fi
  fi

  log_err "Please install Go 1.22+ and rerun setup."
  echo "Install options:"
  echo "  - Homebrew: brew install go"
  echo "  - Official: https://go.dev/dl/"
  return 1
}

ensure_graphviz() {
  if have_cmd dot; then
    log_ok "Graphviz is installed: $(dot -V 2>&1 | head -n 1)"
    return 0
  fi

  log_warn "Graphviz is required to render report PNG graphs."
  if have_cmd brew; then
    if ask_yes_no "Install Graphviz via Homebrew now?" yes; then
      brew install graphviz
      log_ok "Graphviz installed via Homebrew."
      return 0
    fi
  fi

  log_err "Please install Graphviz (dot) and rerun setup."
  echo "Install options:"
  echo "  - Homebrew: brew install graphviz"
  return 1
}

build_cli() {
  mkdir -p "$BIN_DIR"

  log_info "Resolving Go modules..."
  (cd "$PROJECT_DIR" && go mod tidy)

  log_info "Building clientscan binary..."
  (cd "$PROJECT_DIR" && go build -o "$BIN_PATH" ./cmd/clientscan)
  chmod +x "$BIN_PATH"

  log_ok "Binary ready: $BIN_PATH"
}

install_symlink() {
  if ! ask_yes_no "Create a global symlink (clientscan) in /usr/local/bin?" no; then
    return 0
  fi

  if [[ ! -d "/usr/local/bin" ]]; then
    log_warn "/usr/local/bin does not exist; skipping symlink install."
    return 0
  fi

  if ln -sf "$BIN_PATH" "/usr/local/bin/clientscan" 2>/dev/null; then
    log_ok "Symlink installed: /usr/local/bin/clientscan"
    return 0
  fi

  log_warn "Could not write to /usr/local/bin without elevated privileges."
  echo "Run this command manually if you want global usage:"
  echo "  sudo ln -sf '$BIN_PATH' /usr/local/bin/clientscan"
}

run_scan_wizard() {
  local target out timeout
  target=""
  out="$OUT_DIR_DEFAULT"
  timeout="20"

  echo
  echo "Clientscan quick run"
  echo "--------------------"

  read -r -p "Target URL (e.g. https://example.com): " input_target || true
  target="${input_target:-}"
  if [[ -z "$target" ]]; then
    log_warn "Skipping quick run: no URL provided."
    return 0
  fi

  read -r -p "Output directory [$out]: " input_out || true
  out="${input_out:-$out}"

  read -r -p "HTTP timeout in seconds [$timeout]: " input_timeout || true
  timeout="${input_timeout:-$timeout}"

  mkdir -p "$out"
  log_info "Starting scan..."
  "$BIN_PATH" -url "$target" -out "$out" -timeout "$timeout"

  log_ok "Quick run completed."
}

main() {
  echo
  echo "clientscan setup"
  echo "================"

  if [[ ! -f "$PROJECT_DIR/go.mod" ]]; then
    log_err "go.mod not found. Run setup from the clientscan project root."
    exit 1
  fi

  ensure_go
  ensure_graphviz
  build_cli
  install_symlink

  echo
  log_ok "Setup complete."
  echo "Run commands:"
  echo "  $BIN_PATH --help"
  echo "  $BIN_PATH -url https://example.com"
  echo "  $BIN_PATH scan -url https://example.com"

  if ask_yes_no "Run a quick scan now?" no; then
    run_scan_wizard
  fi

  echo
  echo "Done."
}

main "$@"
