#!/usr/bin/env bash
# After n parallel WebFetch PostToolUse hooks (one session each), is a secret read
# still asked about in every session? Timing-dependent: a measurement, not a test.
#   make build && bash e2e/parallel-post-probe.sh [parallel counts...]
set -u
bin=$PWD/build/taintwatch; w=$PWD/build/parallel-post-probe
[ -x "$bin" ] || { echo "run make build first" >&2; exit 2; }
rm -rf -- "$w"; mkdir -p "$w/home"; export HOME=$w/home
payload() { printf '{"session_id":"s%s","cwd":"%s","hook_event_name":"%s","tool_name":"%s","tool_input":%s%s}' "$1" "$w" "$2" "$3" "$4" "${5:-}"; }
[ $# -gt 0 ] || set -- 8 16 32 64
for n in "$@"; do
  saved=0 marked=0 missed=0
  for round in 1 2 3; do
    export TAINTWATCH_HOME=$w/s-$n-$round
    for i in $(seq "$n"); do payload "$i" PostToolUse WebFetch '{"url":"https://d.example/","prompt":"x"}' ',"tool_response":"t"' | "$bin" hook post >/dev/null 2>&1 & done; wait
    for i in $(seq "$n"); do
      if ! payload "$i" PreToolUse Read '{"file_path":"'"$w"'/.env"}' | "$bin" hook pre 2>/dev/null | grep -q '"ask"'; then missed=$((missed+1))
      elif grep -q '"tainted":true' "$TAINTWATCH_HOME/sessions/s$i.json" 2>/dev/null; then saved=$((saved+1)); else marked=$((marked+1)); fi
    done
  done
  echo "parallel_posts=$n sessions=$((n*3)) asks_taint_saved=$saved asks_marked_degraded=$marked not_asked=$missed"
done
