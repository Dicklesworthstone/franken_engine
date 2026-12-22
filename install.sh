#!/usr/bin/env bash
#
# frankenctl installer (franken_engine)
#
# One-liner install (with cache buster):
#   curl -fsSL "https://raw.githubusercontent.com/Dicklesworthstone/franken_engine/main/install.sh?$(date +%s)" | bash
#
# Or without cache buster:
#   curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/franken_engine/main/install.sh | bash
#
# Options:
#   --version vX.Y.Z    Install a specific release tag (default: latest)
#   --prefix PATH       Install under PATH/bin (default: ~/.local).
#   --dest DIR          Install the binary directly into DIR (overrides --prefix).
#   --method MODE       auto (default) tries a checksum-verified GitHub release,
#                       then falls back to a source build. Values: auto|release|source.
#   --ref REF           Override source ref (otherwise selected release, then main).
#   --offline TARBALL   Install using an adjacent .sha256 sidecar; no network access.
#   --easy-mode         Auto-update PATH in shell rc files (~/.zshrc, ~/.bashrc).
#   --verify            Check candidate startup before replacing an existing install.
#   --force             Reinstall even if the target version is already present.
#   --no-verify         Skip checksum + signature verification (testing only).
#   --quiet             Suppress non-error output.
#   --no-gum            Disable gum formatting even if available.
#   -h, --help          Show this help text.
#
# Release artifacts follow the fleet convention (produced by dsr):
#   asset      : frankenctl-<target-triple>.tar.xz
#   checksum   : frankenctl-<target-triple>.tar.xz.sha256       (sha256sum format)
#   signature  : frankenctl-<target-triple>.tar.xz.sigstore.json (cosign, optional)
# Source builds require git, cargo and python3 (to read Cargo artifact JSON).
#
set -euo pipefail
umask 022
shopt -s lastpipe 2>/dev/null || true

OWNER="${OWNER:-Dicklesworthstone}"
REPO="${REPO:-franken_engine}"
BINARY_NAME="frankenctl"
CARGO_PACKAGE="frankenengine-engine"

VERSION="${VERSION:-}"
DEFAULT_PREFIX="${HOME}/.local"
PREFIX="${DEFAULT_PREFIX}"
DEST=""
METHOD="auto"
SOURCE_REF="${FRANKEN_ENGINE_REF:-main}"
SOURCE_REF_EXPLICIT=0
[ -z "${FRANKEN_ENGINE_REF:-}" ] || SOURCE_REF_EXPLICIT=1
OFFLINE_TARBALL=""
EASY=0
VERIFY=0
FORCE_INSTALL=0
NO_CHECKSUM=0
QUIET=0
NO_GUM=0
WORK_DIR=""
LOCK_DIR="${TMPDIR:-/tmp}/frankenctl-install.lock"
LOCK_HELD=0

COSIGN_IDENTITY_RE="${COSIGN_IDENTITY_RE:-^https://github.com/${OWNER}/${REPO}/.github/workflows/.*@refs/tags/.*$}"
COSIGN_OIDC_ISSUER="${COSIGN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"

# ── Output stack: gum when available, ANSI fallback otherwise ──────────────────
HAS_GUM=0
if command -v gum >/dev/null 2>&1 && [ -t 1 ]; then
  HAS_GUM=1
fi

info() {
  [ "$QUIET" -eq 1 ] && return 0
  if [ "$HAS_GUM" -eq 1 ] && [ "$NO_GUM" -eq 0 ]; then gum style --foreground 39 "→ $*"
  else echo -e "\033[0;34m→\033[0m $*"; fi
}
ok() {
  [ "$QUIET" -eq 1 ] && return 0
  if [ "$HAS_GUM" -eq 1 ] && [ "$NO_GUM" -eq 0 ]; then gum style --foreground 42 "✓ $*"
  else echo -e "\033[0;32m✓\033[0m $*"; fi
}
warn() {
  if [ "$HAS_GUM" -eq 1 ] && [ "$NO_GUM" -eq 0 ]; then gum style --foreground 214 "⚠ $*" >&2
  else echo -e "\033[1;33m⚠\033[0m $*" >&2; fi
}
err() {
  if [ "$HAS_GUM" -eq 1 ] && [ "$NO_GUM" -eq 0 ]; then gum style --foreground 196 "✗ $*" >&2
  else echo -e "\033[0;31m✗\033[0m $*" >&2; fi
}
die() { err "$*"; exit 1; }

run_with_spinner() {
  local title="$1"; shift
  if [ "$HAS_GUM" -eq 1 ] && [ "$NO_GUM" -eq 0 ] && [ "$QUIET" -eq 0 ]; then
    gum spin --spinner dot --title "$title" -- "$@"
  else
    info "$title"; "$@"
  fi
}

draw_box() {
  local color="$1"; shift
  local lines=("$@")
  local max_width=0 esc; esc=$(printf '\033')
  local strip="s/${esc}\\[[0-9;]*m//g"
  local line stripped len i
  for line in ${lines[@]+"${lines[@]}"}; do
    stripped=$(printf '%b' "$line" | LC_ALL=C sed "$strip"); len=${#stripped}
    [ "$len" -gt "$max_width" ] && max_width=$len
  done
  local inner=$((max_width + 4)) border=""
  for ((i=0; i<inner; i++)); do border+="═"; done
  printf "\033[%sm╔%s╗\033[0m\n" "$color" "$border"
  for line in ${lines[@]+"${lines[@]}"}; do
    stripped=$(printf '%b' "$line" | LC_ALL=C sed "$strip"); len=${#stripped}
    local pad=$((max_width - len)) pad_str=""
    for ((i=0; i<pad; i++)); do pad_str+=" "; done
    printf "\033[%sm║\033[0m  %b%s  \033[%sm║\033[0m\n" "$color" "$line" "$pad_str" "$color"
  done
  printf "\033[%sm╚%s╝\033[0m\n" "$color" "$border"
}

banner() {
  [ "$QUIET" -eq 1 ] && return 0
  if [ "$HAS_GUM" -eq 1 ] && [ "$NO_GUM" -eq 0 ]; then
    gum style --border normal --border-foreground 39 --padding "0 1" --margin "1 0" \
      "$(gum style --foreground 42 --bold 'frankenctl installer')" \
      "$(gum style --foreground 245 'franken_engine control-plane CLI')"
  else
    echo
    draw_box "0;36" "\033[1;32mfrankenctl installer\033[0m" "\033[0;90mfranken_engine control-plane CLI\033[0m"
    echo
  fi
}

usage() { sed -n '3,38p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; }

# ── Cleanup / locking ─────────────────────────────────────────────────────────
cleanup() {
  # rm -rf, not rmdir: the lock dir holds a `pid` file, so rmdir would always
  # fail and leak the lock (triggering a spurious stale-lock warning next run).
  if [ "$LOCK_HELD" -eq 1 ]; then rm -rf "$LOCK_DIR" 2>/dev/null || true; fi
  if [ -n "${WORK_DIR:-}" ] && [ -d "${WORK_DIR}" ]; then
    case "${WORK_DIR}" in
      "${TMPDIR:-/tmp}"/frankenctl-install.*) rm -rf -- "${WORK_DIR}" ;;
      *) warn "refusing to remove unexpected temp dir: ${WORK_DIR}" ;;
    esac
  fi
}
trap cleanup EXIT INT TERM

acquire_lock() {
  local tries=0
  while ! mkdir "$LOCK_DIR" 2>/dev/null; do
    if [ -f "$LOCK_DIR/pid" ]; then
      local opid; opid=$(cat "$LOCK_DIR/pid" 2>/dev/null || echo "")
      if [ -n "$opid" ] && ! kill -0 "$opid" 2>/dev/null; then
        warn "Removing stale install lock (pid $opid gone)"
        rm -rf "$LOCK_DIR" 2>/dev/null || true; continue
      fi
    fi
    tries=$((tries + 1))
    [ "$tries" -gt 30 ] && die "another install is in progress (lock: $LOCK_DIR)"
    sleep 1
  done
  echo "$$" > "$LOCK_DIR/pid"; LOCK_HELD=1
}

# ── Helpers ───────────────────────────────────────────────────────────────────
command_exists() { command -v "$1" >/dev/null 2>&1; }
require_command() { command_exists "$1" || die "required command not found: $1"; }

PROXY_ARGS=()
setup_proxy() {
  if [ -n "${HTTPS_PROXY:-}" ]; then PROXY_ARGS=(--proxy "$HTTPS_PROXY")
  elif [ -n "${HTTP_PROXY:-}" ]; then PROXY_ARGS=(--proxy "$HTTP_PROXY"); fi
}

compute_sha256() {
  local file="$1"
  # Hash stdin so a filename containing backslashes/newlines cannot change
  # the digest field into sha256sum's escaped-filename record format.
  if command_exists sha256sum; then sha256sum < "$file" | awk '{print $1}'
  elif command_exists shasum; then shasum -a 256 < "$file" | awk '{print $1}'
  elif command_exists openssl; then openssl dgst -sha256 < "$file" | awk '{print $NF}'
  else die "no SHA-256 tool found (install sha256sum, shasum, or openssl)"; fi
}

# frankenctl exposes `frankenctl version` (subcommand), not `--version`. Only the
# first line is the version; later lines list the build's features and revision.
bin_version() {
  local bin="${1:-$DEST_DIR/$BINARY_NAME}"
  { "$bin" version 2>/dev/null || "$bin" --version 2>/dev/null; } | sed -n 1p
}

# Map OS/arch → Rust target triple (matches the dsr release matrix / DCG installer).
detect_platform() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) arch="x86_64" ;;
    arm64|aarch64|arm64e) arch="aarch64" ;;
    *) die "unsupported architecture: $arch" ;;
  esac
  case "${os}-${arch}" in
    linux-x86_64)   TARGET="x86_64-unknown-linux-gnu"  ; TARGET_FALLBACK="x86_64-unknown-linux-musl" ;;
    linux-aarch64)  TARGET="aarch64-unknown-linux-gnu" ; TARGET_FALLBACK="" ;;
    darwin-x86_64)  TARGET="x86_64-apple-darwin"       ; TARGET_FALLBACK="" ;;
    darwin-aarch64) TARGET="aarch64-apple-darwin"      ; TARGET_FALLBACK="" ;;
    *) die "unsupported platform: ${os}/${arch}" ;;
  esac
  if [ "$os" = "linux" ] && grep -qi microsoft /proc/version 2>/dev/null; then
    warn "WSL detected — continuing with the linux build"
  fi
}

asset_name() { printf '%s-%s.tar.xz\n' "$BINARY_NAME" "$1"; }   # arg: target triple
download_url() { printf 'https://github.com/%s/%s/releases/download/%s/%s\n' "$OWNER" "$REPO" "$1" "$2"; }
latest_release_api_url() { printf 'https://api.github.com/repos/%s/%s/releases/latest\n' "$OWNER" "$REPO"; }

download_file() {
  curl -fL --retry 3 --retry-delay 1 --connect-timeout 15 ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} -o "$2" "$1" 2>/dev/null
}

discover_latest_release_tag() {
  local response tag
  response="$(curl -fsSL ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} "$(latest_release_api_url)" 2>/dev/null)" || return 1
  tag="$(printf '%s\n' "$response" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  [ -n "$tag" ] || return 1
  printf '%s\n' "$tag"
}

# ── Preflight ─────────────────────────────────────────────────────────────────
resolve_dest_dir() { if [ -n "$DEST" ]; then DEST_DIR="$DEST"; else DEST_DIR="${PREFIX}/bin"; fi; }

preflight_checks() {
  info "Running preflight checks"
  resolve_dest_dir
  local avail_kb
  avail_kb=$(df -Pk "${TMPDIR:-/tmp}" 2>/dev/null | awk 'NR==2 {print $4}')
  if [ -n "$avail_kb" ] && [ "$avail_kb" -lt 81920 ]; then
    warn "low disk space in ${TMPDIR:-/tmp} (${avail_kb}KB free)"
  fi
  mkdir -p "$DEST_DIR" 2>/dev/null || die "cannot create install dir: $DEST_DIR"
  [ -w "$DEST_DIR" ] || die "install dir not writable: $DEST_DIR"
  if [ -x "$DEST_DIR/$BINARY_NAME" ]; then
    info "Existing install: $(bin_version || echo unknown)"
  fi
}

check_already_installed() {
  [ "$FORCE_INSTALL" -eq 1 ] && return 1
  [ -z "$VERSION" ] && return 1
  [ -x "$DEST_DIR/$BINARY_NAME" ] || return 1
  bin_version | grep -qF "${VERSION#v}"
}

# ── Verification ──────────────────────────────────────────────────────────────
verify_checksum_file() {
  local archive="$1" sha_file="$2" expected actual
  [ "$NO_CHECKSUM" -eq 1 ] && { warn "checksum verification skipped (--no-verify)"; return 0; }
  [ -f "$sha_file" ] && [ -r "$sha_file" ] || die "missing or unreadable checksum sidecar: $sha_file"
  # Each per-artifact sidecar must name exactly one digest. Do not silently
  # accept the first entry in an ambiguous or partially downloaded manifest.
  # A leading backslash is the standard escaped-filename record marker;
  # no pathname from the sidecar is ever opened or evaluated.
  expected="$(LC_ALL=C awk '
    { sub(/\r$/, "") }
    NF { records++; if (records == 1) digest = $1 }
    END {
      if (substr(digest, 1, 1) == "\\") digest = substr(digest, 2)
      if (records != 1 || length(digest) != 64 || digest ~ /[^0-9a-fA-F]/) exit 1
      print tolower(digest)
    }
  ' < "$sha_file")" || die "invalid or ambiguous SHA-256 sidecar: $sha_file"
  actual="$(compute_sha256 "$archive")" || die "cannot hash archive: $archive"
  [ "$actual" = "$expected" ] || die "SHA-256 mismatch: expected $expected, got $actual"
  ok "Checksum verified"
}

verify_checksum() {
  local archive="$1" sha_url="$2"
  [ "$NO_CHECKSUM" -eq 1 ] && { warn "checksum verification skipped (--no-verify)"; return 0; }
  local sha_file; sha_file="${WORK_DIR}/$(basename "$archive").sha256"
  download_file "$sha_url" "$sha_file" || { warn "no .sha256 sidecar for $(basename "$archive")"; return 1; }
  verify_checksum_file "$archive" "$sha_file"
}

verify_sigstore() {
  local archive="$1" sig_url="$2"
  [ "$NO_CHECKSUM" -eq 1 ] && { warn "signature verification skipped (--no-verify)"; return 0; }
  command_exists cosign || { info "cosign not found — skipping signature verification"; return 0; }
  local bundle; bundle="${WORK_DIR}/$(basename "$archive").sigstore.json"
  download_file "$sig_url" "$bundle" || { info "no sigstore bundle published — skipping"; return 0; }
  if cosign verify-blob --bundle "$bundle" \
       --certificate-identity-regexp "$COSIGN_IDENTITY_RE" \
       --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" "$archive" >/dev/null 2>&1; then
    ok "Signature verified (cosign)"
  else
    die "cosign signature verification FAILED"
  fi
}

# ── Install ───────────────────────────────────────────────────────────────────
OPERATOR_BINS=(franken_test262_runner franken_lockstep_runner franken_signature_drift_gate franken_zero_placeholder_gate)
OPERATOR_DATA=(
  crates/franken-engine/tests/test262_conformance_pins.toml
  crates/franken-engine/tests/test262_es2020_profile.toml
  crates/franken-engine/tests/test262_conformance_waivers.toml
  crates/franken-engine/tests/test262_case_vectors.jsonl
  crates/franken-engine/tests/fixtures/parser_phase0_semantic_fixtures.json
  crates/franken-engine/tests/fixtures/lockstep_runtimes.toml
  crates/franken-engine/tests/fixtures/lockstep_canon_rules.toml
  scripts/lockstep_runtime_adapter_node.mjs
  scripts/lockstep_runtime_adapter_bun.mjs
)

# frankenctl resolves helpers beside its real executable. Keep the executable,
# helpers and their immutable inputs in one generation and publish one symlink.
# A failed upgrade leaves the previous generation usable by running processes.
install_operator_bundle() {
  local cli="$1" resources="$2" source helper item generation destination entry hash
  shift 2
  require_command install
  require_command ln
  require_command mv
  [ "$#" -eq "${#OPERATOR_BINS[@]}" ] || die "incomplete operator binary set"
  mkdir -p "$DEST_DIR" || die "cannot create install dir: $DEST_DIR"
  destination="$DEST_DIR/$BINARY_NAME"
  [ ! -d "$destination" ] || die "install destination is a directory: $destination"
  generation="$(mktemp -d "$DEST_DIR/.frankenctl.XXXXXXXX")" || die "cannot stage operator bundle"
  mkdir "$generation/libexec" || die "cannot stage operator tools"
  install -m 0755 "$cli" "$generation/$BINARY_NAME" || die "cannot stage $BINARY_NAME"
  if [[ -n "$VERSION" && "$SOURCE_REF_EXPLICIT" -eq 0 ]]; then
    local reported
    reported="$(bin_version "$generation/$BINARY_NAME")" || die "cannot identify candidate version"
    [[ "$reported" == "$BINARY_NAME ${VERSION#v}" ]] || die "operator bundle version mismatch: $reported (requested $VERSION)"
  fi
  for item in "${OPERATOR_DATA[@]}"; do
    source="$resources/$item"
    [ -s "$source" ] && [ -f "$source" ] && [ ! -L "$source" ] || die "missing operator resource: $item"
    mkdir -p "$generation/${item%/*}" || die "cannot stage $item"
    install -m 0644 "$source" "$generation/$item" || die "cannot install $item"
    hash="$(compute_sha256 "$generation/$item")" || die "cannot digest $item"
    [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || die "invalid digest for $item"
    printf '%s %s\n' "$hash" "$item" >>"$generation/resources.sha256" || die "cannot pin $item"
  done
  for helper in "${OPERATOR_BINS[@]}"; do
    source="$1"
    shift
    [ -f "$source" ] && [ -x "$source" ] && [ ! -L "$source" ] || die "missing operator binary: $helper"
    install -m 0755 "$source" "$generation/libexec/$helper" || die "cannot stage $helper"
    hash="$(compute_sha256 "$generation/libexec/$helper")" || die "cannot digest $helper"
    [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || die "invalid digest for $helper"
    printf '%s\n' "$hash" >"$generation/libexec/$helper.sha256" || die "cannot pin $helper"
  done

  # Bind resource defaults at the Unix package boundary. Preserve the caller's
  # output paths, flags and child status. Never use a compiled-in source tree.
  entry="$generation/operator"
  cat >"$entry" <<'OPERATOR' || die "cannot stage operator entry point"
#!/usr/bin/env bash
set -euo pipefail
base="$(cd "${0%/*}" && pwd -P)"
name="${0##*/}"
tool="$base/libexec/$name"
tests="$base/crates/franken-engine/tests"
digest() {
  if command -v sha256sum >/dev/null; then sha256sum <"$1" | awk '{print $1}'
  elif command -v shasum >/dev/null; then shasum -a 256 <"$1" | awk '{print $1}'
  else openssl dgst -sha256 <"$1" | awk '{print $NF}'; fi
}
if [[ ! -x "$tool" || -L "$tool" || "$(digest "$tool")" != "$(<"$tool.sha256")" ]]; then
  echo "installed helper integrity mismatch: $name" >&2
  exit 2
fi
if [[ "$name" == franken_test262_runner || "$name" == franken_lockstep_runner ]]; then
  [[ -s "$base/resources.sha256" ]] || { echo "missing operator resource hashes" >&2; exit 2; }
  while read -r expected item; do
    if [[ ! -f "$base/$item" || -L "$base/$item" || "$(digest "$base/$item")" != "$expected" ]]; then
      echo "installed resource integrity mismatch: $item" >&2
      exit 2
    fi
  done <"$base/resources.sha256"
fi
# The parent probes each sibling before it dispatches a command. Keep
# the probe a single argument, after verifying the installed files and
# before adding operator defaults or asking a peer runtime for its version.
if [[ $# -eq 1 && "$1" == --build-fingerprint ]]; then
  exec "$tool" "$@"
fi
case "$name" in
  franken_test262_runner)
    exec "$tool" --pins "$tests/test262_conformance_pins.toml" --profile "$tests/test262_es2020_profile.toml" \
      --waivers "$tests/test262_conformance_waivers.toml" --case-vectors "$tests/test262_case_vectors.jsonl" "$@" ;;
  franken_lockstep_runner)
    defaults=(--fixture-catalog "$tests/fixtures/parser_phase0_semantic_fixtures.json" --canon-rules "$tests/fixtures/lockstep_canon_rules.toml")
    # A caller-provided config can refer to scripts relative to their cwd.
    if [[ "${1:-}" == --runtime-specs ]]; then exec "$tool" "${defaults[@]}" "$@"; fi
    if [[ "${1:-}" == --out && $# -ge 2 && "$2" != /* ]]; then set -- --out "$PWD/$2" "${@:3}"; fi
    cd "$base" || exit 1
    specs="$tests/fixtures/lockstep_runtimes.toml"
    # The report's version_pin comes from this file, not the executable.
    # Show the versions resolved in the same directory as the runner.
    for runtime in node bun; do
      pin="$(awk -F '"' -v prefix="$runtime@" '$1 ~ /^version_pin *= *$/ && index($2, prefix) == 1 {print $2}' "$specs")"
      if [[ -z "$pin" ]]; then continue; fi
      version="$("$runtime" --version)" || { echo "cannot identify $runtime for lockstep" >&2; exit 2; }
      actual="$runtime@${version#v}"
      if [[ "$pin" != "$actual" ]]; then
        printf 'lockstep runtime mismatch: declared %s, running %s. Results do not verify the pinned profile.\n' "$pin" "$actual" >&2
      fi
    done
    exec "$tool" "${defaults[@]}" --runtime-specs "$specs" "$@" ;;
  franken_zero_placeholder_gate)
    args=()
    while (( $# )); do
      case "$1" in
        --scan-src) exec "$tool" "${args[@]}" "$@" ;;
        --out-dir|--epoch|--waivers) args+=("$1" "$2"); shift 2 ;;
        *) break ;;
      esac
    done
    echo "installed zero-placeholder needs --scan-src <source directory>" >&2
    exit 2 ;;
  franken_signature_drift_gate) exec "$tool" "$@" ;;
  *) exit 2 ;;
esac
OPERATOR
  chmod 0755 "$entry" || die "cannot enable operator entry point"
  for helper in "${OPERATOR_BINS[@]}"; do
    ln "$entry" "$generation/$helper" || die "cannot link $helper"
  done
  self_test "$generation/$BINARY_NAME"
  ln -s "${generation##*/}/$BINARY_NAME" "$generation/publish" || die "cannot stage operator link"
  mv -f -- "$generation/publish" "$destination" || die "cannot publish $BINARY_NAME"
  ok "Installed $BINARY_NAME and operator tools → $destination"
}

install_binary() {
  require_command install
  require_command mktemp
  require_command mv
  local source="$1" destination="$DEST_DIR/$BINARY_NAME" staged
  [ -f "$source" ] && [ -x "$source" ] || die "not an executable file: $source"
  mkdir -p "$DEST_DIR" || die "cannot create install dir: $DEST_DIR"
  [ ! -d "$destination" ] || die "install destination is a directory: $destination"
  # Stage on the destination filesystem: publication is a rename, never a
  # truncating write into a working (or currently executing) installation.
  # Explicit guards are necessary: release installation runs inside an if,
  # where Bash disables errexit throughout the nested function calls.
  staged="$(mktemp "$DEST_DIR/.${BINARY_NAME}.XXXXXXXX")" \
    || die "cannot stage installation in $DEST_DIR"
  install -m 0755 "$source" "$staged" \
    || die "cannot stage $BINARY_NAME; previous install unchanged (candidate: $staged)"
  self_test "$staged"
  mv -f -- "$staged" "$destination" \
    || die "cannot publish $BINARY_NAME; candidate retained at $staged"
  ok "Installed $BINARY_NAME → $destination"
}

extract_and_install() {
  local archive="$1" extract_dir diagnostics candidates candidate bin="" count=0
  require_command tar
  require_command find
  require_command mktemp
  extract_dir="$(mktemp -d "${WORK_DIR}/extract.XXXXXXXX")" \
    || die "cannot create archive extraction directory"
  # bsdtar can skip a damaged header, warn and still exit zero. A release
  # must extract cleanly before we inspect or run any of its executables.
  diagnostics="$(mktemp "${WORK_DIR}/tar-stderr.XXXXXXXX")" \
    || die "cannot create archive diagnostics file"
  if ! tar -xf "$archive" -C "$extract_dir" 2>"$diagnostics" || [ -s "$diagnostics" ]; then
    cat "$diagnostics" >&2
    die "archive extraction failed: $archive"
  fi
  candidates="${WORK_DIR}/binary-candidates"
  find "$extract_dir" -type f -name "$BINARY_NAME" -perm -u+x -print0 > "$candidates" \
    || die "cannot inspect extracted archive: $archive"
  while IFS= read -r -d '' candidate; do
    count=$((count + 1))
    bin="$candidate"
  done < "$candidates"
  [ "$count" -eq 1 ] || die "archive must contain exactly one executable $BINARY_NAME (found $count)"
  local dir="${bin%/*}" helper found=0
  local -a helpers=()
  for helper in "${OPERATOR_BINS[@]}"; do
    helpers+=("$dir/$helper")
    if [[ -e "$dir/$helper" || -L "$dir/$helper" ]]; then found=1; fi
  done
  if [[ "$found" -eq 1 ]]; then
    install_operator_bundle "$bin" "$dir" "${helpers[@]}"
  else
    # Previously published archives contain only frankenctl.
    install_binary "$bin"
  fi
}

# Try a single target triple's asset; returns 1 on any miss.
try_release_target() {
  local tag="$1" target="$2" asset url archive
  asset="$(asset_name "$target")"
  url="$(download_url "$tag" "$asset")"
  archive="${WORK_DIR}/${asset}"
  info "Trying release asset ${asset} (${tag})"
  download_file "$url" "$archive" || { warn "asset not found: $asset"; return 1; }
  verify_checksum "$archive" "${url}.sha256" || return 1
  verify_sigstore "$archive" "${url}.sigstore.json"
  extract_and_install "$archive"
}

install_from_release() {
  local tag="$1"
  try_release_target "$tag" "$TARGET" && return 0
  if [ -n "${TARGET_FALLBACK:-}" ]; then
    info "Primary target failed; trying fallback ${TARGET_FALLBACK}"
    try_release_target "$tag" "$TARGET_FALLBACK" && return 0
  fi
  return 1
}

install_from_offline() {
  [ -f "$OFFLINE_TARBALL" ] || die "offline tarball not found: $OFFLINE_TARBALL"
  info "Installing from local tarball: $OFFLINE_TARBALL"
  require_command cp
  require_command mktemp
  local staged_dir archive
  staged_dir="$(mktemp -d "${WORK_DIR}/offline.XXXXXXXX")" \
    || die "cannot stage offline archive"
  archive="$staged_dir/archive"
  cp -- "$OFFLINE_TARBALL" "$archive" || die "cannot copy offline archive: $OFFLINE_TARBALL"
  # Offline is a transport choice, not permission to bypass integrity checks.
  # The sidecar must come from a trusted source: a hash alone does not prove
  # publisher identity. No signature service or network tool is invoked here.
  # Extract the same private snapshot that was hashed, not a mutable original.
  verify_checksum_file "$archive" "${OFFLINE_TARBALL}.sha256"
  extract_and_install "$archive"
}

# Select only the executable reported by this successful Cargo invocation.
# CARGO_TARGET_DIR, build.target and build.target-dir can all change its path.
# Never infer it from a guessed target/release directory or parse JSON with sed.
cargo_built_executable() {
  python3 - "$1" "$2" "${3:-$BINARY_NAME}" <<'PYTHON'
import json
import os
import sys

messages, manifest, binary = sys.argv[1:]
manifest = os.path.realpath(manifest)
executables = set()
finished = False
try:
    with open(messages, encoding="utf-8") as stream:
        for line in stream:
            # Cargo shims may print informational non-JSON lines to stdout.
            if not line.lstrip().startswith("{"):
                continue
            event = json.loads(line)
            reason = event.get("reason")
            if reason == "build-finished":
                if finished or event.get("success") is not True:
                    raise ValueError("Cargo did not report one successful build")
                finished = True
            elif reason == "compiler-artifact":
                if finished:
                    raise ValueError("artifact appeared after build completion")
                target = event.get("target", {})
                if target.get("name") != binary or target.get("kind") != ["bin"]:
                    continue
                if event.get("profile", {}).get("test") is not False:
                    continue
                origin = event.get("manifest_path")
                if not isinstance(origin, str) or os.path.realpath(origin) != manifest:
                    continue
                executable = event.get("executable")
                if not isinstance(executable, str) or not os.path.isabs(executable):
                    raise ValueError("binary artifact has no absolute executable path")
                if any(character in executable for character in "\0\r\n"):
                    raise ValueError("binary artifact path cannot be represented safely in Bash")
                executables.add(executable)
    if not finished or len(executables) != 1:
        raise ValueError(f"expected one {binary} executable from a completed build")
    executable = executables.pop()
    if not os.path.isfile(executable) or not os.access(executable, os.X_OK):
        raise ValueError("reported binary is not an executable file")
    print(executable)
except (OSError, ValueError, TypeError, AttributeError) as error:
    print(f"Cannot select Cargo executable: {error}", file=sys.stderr)
    sys.exit(1)
PYTHON
}

install_from_source() {
  require_command git
  command_exists cargo || die "cargo is required for the source build; install Rust via rustup, or use a published release"
  require_command python3
  local src="${WORK_DIR}/source" url="https://github.com/${OWNER}/${REPO}.git"
  local revision lock_sha built messages="${WORK_DIR}/cargo-build.jsonl"
  mkdir -p "$src" || die "cannot create source directory: $src"
  info "Fetching ${REPO}@${SOURCE_REF} for source build"
  # One path for branches, tags and immutable commit IDs; do not retry a
  # failed fetch by silently changing source identity or reusing a partial clone.
  (cd "$src" && git init -q && git remote add origin "$url" \
     && git fetch --depth 1 -- origin "$SOURCE_REF" \
     && git checkout -q --detach FETCH_HEAD) \
    || die "failed to fetch ${REPO}@${SOURCE_REF}"
  revision="$(git -C "$src" rev-parse --verify 'HEAD^{commit}')" \
    || die "cannot identify fetched source commit"
  [ -f "$src/Cargo.lock" ] || die "source has no Cargo.lock: ${REPO}@${revision}"
  lock_sha="$(compute_sha256 "$src/Cargo.lock")" || die "cannot hash source Cargo.lock"
  info "Source commit: $revision; Cargo.lock SHA-256: $lock_sha"
  info "Building $BINARY_NAME from source (this can take a while)"
  # Invoke the caller's normal Cargo shim, with its admission and target/cache
  # environment untouched. Keep rendered diagnostics on stderr, and capture
  # only the machine-readable build stream. --locked forbids lockfile updates.
  local manifest="$src/crates/franken-engine/Cargo.toml" helper artifact
  # Build the feature set of scripts/dsr/franken_engine.yaml, so a source install
  # and a published release accept the same commands. test_install.py compares
  # them. Tags older than this feature keep the build they were released with.
  local -a features=(--no-default-features)
  if grep -q '^governance-surfaces = ' "$manifest"; then
    features=(--features frankenengine-engine/governance-surfaces)
  fi
  local -a bins=(--bin "$BINARY_NAME") helpers=()
  # Older source tags can predate the operator suite.
  if [[ -f "$src/crates/franken-engine/src/bin/franken_test262_runner.rs" ]]; then
    for helper in "${OPERATOR_BINS[@]}"; do bins+=(--bin "$helper"); done
  fi
  (cd "$src" && FRANKENENGINE_GIT_SHA="$revision" cargo build --release --locked "${features[@]}" \
    --message-format=json-render-diagnostics --manifest-path "$src/Cargo.toml" \
    -p "$CARGO_PACKAGE" "${bins[@]}" > "$messages") \
    || die "source build failed for ${REPO}@${revision}; previous install unchanged"
  built="$(cargo_built_executable "$messages" "$src/crates/franken-engine/Cargo.toml")" \
    || die "Cargo did not produce a usable $BINARY_NAME for ${REPO}@${revision}"
  if [[ "${#bins[@]}" -gt 2 ]]; then
    for helper in "${OPERATOR_BINS[@]}"; do
      artifact="$(cargo_built_executable "$messages" "$manifest" "$helper")" \
        || die "Cargo did not produce $helper for ${REPO}@${revision}"
      helpers+=("$artifact")
    done
    install_operator_bundle "$built" "$src" "${helpers[@]}"
  else
    install_binary "$built"
  fi
}

# ── Shell integration ─────────────────────────────────────────────────────────
install_completions() {
  local bin="$DEST_DIR/$BINARY_NAME" sh target
  "$bin" completions --help >/dev/null 2>&1 || return 0
  for sh in bash zsh fish; do
    case "$sh" in
      bash) target="${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions/$BINARY_NAME" ;;
      zsh)  target="${XDG_DATA_HOME:-$HOME/.local/share}/zsh/site-functions/_$BINARY_NAME" ;;
      fish) target="${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions/$BINARY_NAME.fish" ;;
    esac
    mkdir -p "$(dirname "$target")" 2>/dev/null || continue
    if "$bin" completions "$sh" > "$target" 2>/dev/null; then info "Installed $sh completions"
    else rm -f "$target" 2>/dev/null || true; fi
  done
}

maybe_add_path() {
  case ":$PATH:" in *:"$DEST_DIR":*) return 0 ;; esac
  if [ "$EASY" -eq 1 ]; then
    local rc
    for rc in "$HOME/.zshrc" "$HOME/.bashrc"; do
      [ -e "$rc" ] && [ -w "$rc" ] && echo "export PATH=\"$DEST_DIR:\$PATH\"" >> "$rc"
    done
    warn "Added $DEST_DIR to PATH in shell rc files — restart your shell"
  else
    warn "$DEST_DIR is not on PATH. Add it, or re-run with --easy-mode"
  fi
}

self_test() {
  [ "$VERIFY" -eq 1 ] || return 0
  info "Running self-test"
  local bin="${1:-$DEST_DIR/$BINARY_NAME}"
  bin_version "$bin" >/dev/null 2>&1 || die "self-test failed: could not run $bin"
  ok "Self-test passed"
}

final_summary() {
  [ "$QUIET" -eq 1 ] && return 0
  local ver; ver="$(bin_version || echo "$BINARY_NAME")"
  echo
  draw_box "0;32" \
    "\033[1;32m✓ $BINARY_NAME installed\033[0m" \
    "Version : $ver" \
    "Location: $DEST_DIR/$BINARY_NAME" \
    "" \
    "Run \033[1mfrankenctl --help\033[0m to get started." \
    "Uninstall: rm -f $DEST_DIR/$BINARY_NAME"
  echo
}

# ── Arg parsing ───────────────────────────────────────────────────────────────
parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --version) shift; [ $# -gt 0 ] || die "--version requires a tag"; VERSION="$1" ;;
      --prefix)  shift; [ $# -gt 0 ] || die "--prefix requires a path"; PREFIX="$1" ;;
      --dest)    shift; [ $# -gt 0 ] || die "--dest requires a dir"; DEST="$1" ;;
      --method)  shift; [ $# -gt 0 ] || die "--method requires auto|release|source"; METHOD="$1" ;;
      --ref)     shift; [ $# -gt 0 ] && [ -n "$1" ] || die "--ref requires a git ref"; SOURCE_REF="$1"; SOURCE_REF_EXPLICIT=1 ;;
      --offline) shift; [ $# -gt 0 ] || die "--offline requires a tarball path"; OFFLINE_TARBALL="$1"; METHOD="offline" ;;
      --easy-mode) EASY=1 ;;
      --verify)    VERIFY=1 ;;
      --force)     FORCE_INSTALL=1 ;;
      --no-verify) NO_CHECKSUM=1 ;;
      --quiet)     QUIET=1 ;;
      --no-gum)    NO_GUM=1 ;;
      -h|--help)   usage; exit 0 ;;
      *) die "unknown argument: $1 (try --help)" ;;
    esac
    shift
  done
  case "$METHOD" in auto|release|source|offline) ;; *) die "unsupported --method: $METHOD" ;; esac
  if [ "$SOURCE_REF_EXPLICIT" -eq 0 ] && [ -n "$VERSION" ]; then
    SOURCE_REF="$VERSION"
  fi
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
  parse_args "$@"
  if [ "$METHOD" = "auto" ] || [ "$METHOD" = "release" ]; then
    require_command curl
  fi
  setup_proxy
  banner
  detect_platform
  info "Platform: ${TARGET} — install prefix: ${DEST:-$PREFIX}"

  WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/frankenctl-install.XXXXXXXX")" \
    || die "cannot create installer workspace"
  acquire_lock
  preflight_checks

  if check_already_installed; then
    ok "$BINARY_NAME $VERSION already installed (use --force to reinstall)"
    install_completions; self_test; exit 0
  fi

  if [ "$METHOD" = "offline" ]; then
    install_from_offline; install_completions; maybe_add_path; self_test; final_summary; return 0
  fi

  if [ "$METHOD" = "auto" ] || [ "$METHOD" = "release" ]; then
    local tag="$VERSION"
    [ -z "$tag" ] && tag="$(discover_latest_release_tag || true)"
    if [ -n "$tag" ]; then
      if install_from_release "$tag"; then
        install_completions; maybe_add_path; self_test; final_summary; return 0
      fi
      [ "$METHOD" = "release" ] && die "release install failed for tag $tag"
      # A missing asset is not permission to compile a different revision.
      [ "$SOURCE_REF_EXPLICIT" -eq 1 ] || SOURCE_REF="$tag"
      warn "no usable release asset for ${TARGET}; falling back to source build"
    else
      [ "$METHOD" = "release" ] && die "no published GitHub releases found for ${OWNER}/${REPO}"
      warn "no published GitHub releases found; falling back to source build"
    fi
  fi

  install_from_source
  install_completions; maybe_add_path; self_test; final_summary
}

# Run main when executed or piped (curl | bash leaves BASH_SOURCE unset under set -u),
# but not when sourced for testing.
if [ "${BASH_SOURCE[0]:-$0}" = "$0" ]; then
  main "$@"
fi
