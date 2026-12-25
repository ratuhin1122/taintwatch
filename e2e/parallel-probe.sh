#!/usr/bin/env bash
# How many parallel PreToolUse hooks still ask for Read .env in a tainted session?
# Timing-dependent, so it is a measurement, not part of `make e2e`.
#   make build && bash e2e/parallel-probe.sh [saved-sessions] [parallel counts...]
set -u
saved=${1:-0}; shift || true
bin=$PWD/build/taintwatch; w=$PWD/build/parallel-probe
[ -x "$bin" ] || { echo "run make build first" >&2; exit 2; }
rm -rf -- "$w"; mkdir -p "$w/home" "$w/project"; export HOME=$w/home
echo FAKE_ONLY=1 > "$w/project/.env"
umask 077
post='{"session_id":"s","cwd":"'$w'/project","hook_event_name":"PostToolUse","tool_name":"WebFetch","tool_input":{"url":"https://docs.example/","prompt":"x"},"tool_response":"text"}'
pre='{"session_id":"s","cwd":"'$w'/project","hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"'$w'/project/.env"}}'
[ $# -gt 0 ] || set -- 8 16 32 64
for n in "$@"; do for mode in open closed; do
  ask=0 other=0
  for round in 1 2 3 4 5; do
    export TAINTWATCH_HOME=$w/s-$n-$mode-$round
    printf '%s' "$post" | "$bin" hook post >/dev/null
    for ((i=0; i<saved; i++)); do printf '{"id":"f%s","tainted":false,"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}\n' "$i" > "$TAINTWATCH_HOME/sessions/f$i.json"; done
    for i in $(seq "$n"); do printf '%s' "$pre" | "$bin" hook pre --fail-mode $mode > "$w/o-$i" 2>> "$w/err-$mode" & done; wait
    for i in $(seq "$n"); do if grep -q '"ask"' "$w/o-$i"; then ask=$((ask+1)); else other=$((other+1)); fi; done
  done
  echo "saved_sessions=$saved parallel=$n mode=$mode calls=$((n*5)) ask=$ask not_asked=$other"
done; done
sort "$w/err-open" | uniq -c
