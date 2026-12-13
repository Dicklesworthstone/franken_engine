# shellcheck shell=bash
# Resolve a tc39/test262 tree at the pinned commit without mutating any shared
# checkout (bd-9vouw.4).
#
# A shared repository can supply an older commit to an independent shallow
# cache. TEST262_FETCH=1 explicitly permits fetching the pin from tc39 instead.
# TEST262_PINNED_TREE sets the cache location. Never check out a different
# revision in the shared repository or reuse a partial set of tests.
#
# Usage:
#   source scripts/lib/test262_pinned_tree.sh
#   tree="$(test262_pinned_tree "$checkout" "$pins_toml")" || exit 2
#
# Prints the resolved tree on stdout and diagnostics on stderr.

test262_pinned_commit() {
  local pins="$1"
  awk '/^[[:space:]]*test262_commit[[:space:]]*=/ {
    count++
    sub(/^[^=]*=[[:space:]]*/, "")
    sub(/[[:space:]]*(#.*)?$/, "")
    if ($0 ~ /^"[0-9a-f]+"$/) $0 = substr($0, 2, length($0) - 2)
    if ($0 ~ /^[0-9a-f]+$/ && length($0) == 40) pin = $0
  }
  END { if (count != 1 || !pin) exit 1; print pin }' "$pins"
}

test262_git() {
  local root=$1
  shift
  GIT_NO_REPLACE_OBJECTS=1 git --no-optional-locks -C "$root" --git-dir=.git \
    -c core.fsmonitor=false -c 'http.userAgent=franken_engine-agent (+https://github.com/Dicklesworthstone/franken_engine)' "$@"
}

test262_verify_tree() {
  local root=$1 pin=$2 actual changes flags
  [[ -d "$root/.git" && -d "$root/test" && -d "$root/harness" ]] || {
    echo "test262: expected a standalone checkout with test/ and harness/ at $root" >&2
    return 1
  }
  actual="$(test262_git "$root" rev-parse --verify 'HEAD^{commit}')" || return 1
  if [[ "$actual" != "$pin" ]]; then
    echo "test262: $root is at $actual, expected $pin" >&2
    return 1
  fi
  # Git status alone reports a clean tree even with thousands of files
  # hidden by skip-worktree or assume-unchanged bits.
  flags="$(test262_git "$root" ls-files -v -- test harness)" || return 1
  if [[ -z "$flags" ]] || ! awk '/^H / { next } { exit 1 }' <<<"$flags"; then
    echo "test262: sparse, incomplete or hidden index entries in $root" >&2
    return 1
  fi
  changes="$(test262_git "$root" status --porcelain --ignored --untracked-files=all -- test harness)" || return 1
  if [[ -n "$changes" ]]; then
    echo "test262: modified or extra inputs in $root: ${changes%%$'\n'*}" >&2
    return 1
  fi
}

test262_pinned_tree() {
  local checkout="${1%/}" pins=$2 pin actual="" tree source stage
  pin="$(test262_pinned_commit "$pins")" || {
    echo "test262: expected one full test262_commit in $pins" >&2
    return 1
  }
  if [[ -d "$checkout/.git" ]]; then
    actual="$(test262_git "$checkout" rev-parse --verify 'HEAD^{commit}')" || return 1
  fi
  tree="${TEST262_PINNED_TREE:-${XDG_CACHE_HOME:-$HOME/.cache}/franken_engine/test262/$pin}"
  if [[ "$actual" == "$pin" ]]; then
    tree=$checkout
  elif [[ ! -e "$tree" && ! -L "$tree" ]]; then
    if [[ "${TEST262_FETCH:-0}" == 1 ]]; then
      source=https://github.com/tc39/test262.git
    elif [[ -n "$actual" ]] && GIT_NO_LAZY_FETCH=1 test262_git "$checkout" cat-file -e "${pin}^{commit}"; then
      source="$(cd "$checkout" && pwd -P)" || return 1
    else
      echo "test262: no local source for $pin. Supply a checkout or set TEST262_FETCH=1" >&2
      return 1
    fi
    mkdir -p "$(dirname "$tree")" || return 1
    stage="$(mktemp -d "$tree.partial.XXXXXXXX")" || return 1
    echo "test262: fetching $pin into $stage" >&2
    git -C "$stage" init --quiet --initial-branch=main || return 1
    test262_git "$stage" fetch --no-tags --depth=1 "$source" "$pin" >&2 || return 1
    test262_git "$stage" checkout --quiet --detach "$pin" || return 1
    test262_verify_tree "$stage" "$pin" || return 1
    # Rename as a directory, never nest a losing fetch inside a winner.
    python3 - "$stage" "$tree" <<'PY' || return 1
import os, sys
try:
    os.rename(sys.argv[1], sys.argv[2])
except OSError:
    if not os.path.isdir(sys.argv[2]):
        raise
PY
  fi
  test262_verify_tree "$tree" "$pin" || return 1
  (cd "$tree" && pwd -P)
}
