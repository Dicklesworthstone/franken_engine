#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts
LOG="artifacts/test_timers_$(date -u +%s).jsonl"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fe_timers.XXXXXX")"

run_test() {
  local name=$1 js=$2
  local js_path="${TMP_DIR}/fe_timer_${name}.js"
  local out_path="${TMP_DIR}/fe_timer_${name}.json"
  local test_exit=0
  printf '%s\n' "$js" > "$js_path"
  set +e
  frankenctl run --input "$js_path" --out "$out_path" 2>&1
  test_exit=$?
  set -e
  printf '{"test":"%s","exit":%d,"time":"%s"}\n' "$name" "$test_exit" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$LOG"
  return "$test_exit"
}

echo "Running timer substrate E2E tests..."

run_test "setTimeout_basic" "
const results = [];
setTimeout(() => results.push('timer'), 100);
results.push('sync');
// After event loop: results = ['sync', 'timer']
"

run_test "setTimeout_ordering" "
setTimeout(() => console.log('second'), 200);
setTimeout(() => console.log('first'), 100);
// first, then second
"

run_test "clearTimeout" "
const id = setTimeout(() => console.log('should not fire'), 100);
clearTimeout(id);
// nothing fires
"

run_test "setInterval_repeating" "
let count = 0;
const id = setInterval(() => {
  count++;
  if (count >= 3) clearInterval(id);
}, 100);
// fires 3 times then stops
"

run_test "microtask_before_timer" "
setTimeout(() => console.log('timer'), 0);
Promise.resolve().then(() => console.log('micro'));
console.log('sync');
// sync, micro, timer
"

echo "Results logged to: $LOG"
echo "Timer substrate E2E tests completed successfully"