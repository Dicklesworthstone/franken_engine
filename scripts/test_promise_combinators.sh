#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts
LOG="artifacts/test_promise_combinators_$(date -u +%s).jsonl"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fe_promise_combinators.XXXXXX")"

run_test() {
  local name=$1 js=$2
  local js_path="${TMP_DIR}/fe_pc_${name}.js"
  local out_path="${TMP_DIR}/fe_pc_${name}.json"
  local test_exit=0
  printf '%s\n' "$js" > "$js_path"
  set +e
  frankenctl run --input "$js_path" --out "$out_path" 2>&1
  test_exit=$?
  set -e
  printf '{"test":"%s","exit":%d,"time":"%s"}\n' "$name" "$test_exit" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$LOG"
  return "$test_exit"
}

echo "Running Promise combinator E2E tests..."

run_test "all_fulfilled" "Promise.all([Promise.resolve(1), Promise.resolve(2)]).then(v => v);"
run_test "all_one_reject" "Promise.all([Promise.resolve(1), Promise.reject('err')]).catch(e => e);"
run_test "race_first_wins" "Promise.race([Promise.resolve('fast'), Promise.resolve('slow')]).then(v => v);"
run_test "allSettled_mixed" "Promise.allSettled([Promise.resolve(1), Promise.reject('e')]).then(v => v);"
run_test "any_first_fulfill" "Promise.any([Promise.reject('a'), Promise.resolve('b')]).then(v => v);"
run_test "any_all_reject" "Promise.any([Promise.reject('a'), Promise.reject('b')]).catch(e => e);"

echo "Results logged to: $LOG"
echo "Promise combinator E2E tests completed successfully"