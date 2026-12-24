#!/bin/bash
# Local 24 h+ fuzzing with terminal dashboard + journal + final report.
# No network required: libFuzzer runs locally only (CPU/RAM).
# Usage:
#   ./fuzz/run_24h.sh                              # 24 h, 4 targets x 4 workers
#   FUZZ_WORKERS=6 ./fuzz/run_24h.sh               # 4 targets x 6 workers (24 cores)
#   FUZZ_DURATION=60 ./fuzz/run_24h.sh             # short test (60 s)
#   FUZZ_REFRESH=5 ./fuzz/run_24h.sh               # dashboard refresh (s)
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CXX="${CXX:-/usr/local/opt/llvm@22/bin/clang++}"
BUILD="$ROOT/build-fuzz"
DURATION="${FUZZ_DURATION:-86400}"
WORKERS="${FUZZ_WORKERS:-4}"
REFRESH="${FUZZ_REFRESH:-5}"
TARGETS="fuzz_p2p fuzz_tx fuzz_block fuzz_sig"
TOTAL_TASKS=$((4 * WORKERS))
STAMP=$(date +%Y%m%d_%H%M%S)
RUN="$BUILD/fuzz24h_$STAMP"
LOGS="$RUN/logs"
ART="$RUN/artifacts"
PIDS="$RUN/pids"
STATUS_DIR="$RUN/status"
CORPUS="$BUILD/corpus"
JOURNAL="$RUN/journal.log"
REPORT="$RUN/RAPPORT_FUZZING_24H.txt"
mkdir -p "$LOGS" "$ART" "$PIDS" "$STATUS_DIR" "$CORPUS"

printf '=== NAKAMOTO-Q fuzzing — build then start — duration %ss — %d workers/target ===\n' \
  "$DURATION" "$WORKERS" | tee -a "$JOURNAL"

echo "== disposable build (build-fuzz) =="
if ! cmake -S "$ROOT" -B "$BUILD" -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_PREFIX_PATH=/usr/local -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DNQ_BUILD_FUZZERS=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >"$RUN/build.log" 2>&1 ||
   ! cmake --build "$BUILD" -j >>"$RUN/build.log" 2>&1; then
  echo "BUILD FAILED — see $RUN/build.log" >&2
  exit 1
fi

START=$(date +%s)
START_HUMAN=$(date '+%Y-%m-%d %H:%M:%S')
printf '=== Effective start %s — duration %ss — %d tasks (4 targets x %d workers) ===\n' \
  "$START_HUMAN" "$DURATION" "$TOTAL_TASKS" "$WORKERS" | tee -a "$JOURNAL"

for t in $TARGETS; do
  mkdir -p "$CORPUS/$t" "$ART/$t"
  w=1
  while [ "$w" -le "$WORKERS" ]; do
    (
      "$BUILD/$t" "$CORPUS/$t" \
        -max_total_time="$DURATION" -max_len=65536 -rss_limit_mb=2048 \
        -timeout=10 -print_final_stats=1 \
        -artifact_prefix="$ART/$t/" >"$LOGS/$t.$w.log" 2>&1
      rc=$?
      printf '%s\n' "$rc" >"$STATUS_DIR/$t.$w"
    ) &
    echo $! >"$PIDS/$t.$w"
    w=$((w + 1))
  done
done

INTERRUPTED=0

worker_state() {
  t="$1"; w="$2"
  if [ -f "$STATUS_DIR/$t.$w" ]; then
    rc=$(cat "$STATUS_DIR/$t.$w" 2>/dev/null || echo 1)
    if [ "$rc" = "0" ]; then echo "DONE"; else echo "CRASH($rc)"; fi
  elif kill -0 "$(cat "$PIDS/$t.$w" 2>/dev/null)" 2>/dev/null; then
    echo "RUNNING"
  else
    echo "STOPPED?"
  fi
}

# Complete "done running crash other" for one target.
target_summary() {
  t="$1"; fin=0; run=0; cr=0; other=0; w=1
  while [ "$w" -le "$WORKERS" ]; do
    st=$(worker_state "$t" "$w")
    case "$st" in
      DONE) fin=$((fin + 1)) ;;
      RUNNING) run=$((run + 1)) ;;
      CRASH*) cr=$((cr + 1)) ;;
      *) other=$((other + 1)) ;;
    esac
    w=$((w + 1))
  done
  echo "$fin $run $cr $other"
}

target_execs() {
  t="$1"; total=0; w=1
  while [ "$w" -le "$WORKERS" ]; do
    log="$LOGS/$t.$w.log"
    line=$(grep -E '^#[0-9]+' "$log" 2>/dev/null | tail -1)
    if [ -n "$line" ]; then
      ex=$(echo "$line" | sed -E 's/^#([0-9]+).*/\1/')
      total=$((total + ex))
    fi
    w=$((w + 1))
  done
  echo "$total"
}

target_rate() {
  t="$1"; total=0; w=1
  while [ "$w" -le "$WORKERS" ]; do
    log="$LOGS/$t.$w.log"
    line=$(grep -E '^#[0-9]+' "$log" 2>/dev/null | tail -1)
    if [ -n "$line" ]; then
      r=$(echo "$line" | sed -nE 's/.*exec\/s: ([0-9]+).*/\1/p')
      total=$((total + ${r:-0}))
    fi
    w=$((w + 1))
  done
  echo "$total"
}

target_corpus() { find "$CORPUS/$1" -type f 2>/dev/null | wc -l | tr -d ' '; }
target_artifacts() { find "$ART/$1" -type f 2>/dev/null | wc -l | tr -d ' '; }

log_journal() {
  now=$(date +%s)
  elapsed=$((now - START))
  left=$((DURATION - elapsed))
  [ "$left" -lt 0 ] && left=0
  finished=0; running=0; crashed=0; total_execs=0; detail=""
  for t in $TARGETS; do
    set -- $(target_summary "$t")
    fin=$1; run=$2; cr=$3; other=$4
    ex=$(target_execs "$t")
    co=$(target_corpus "$t")
    ar=$(target_artifacts "$t")
    finished=$((finished + fin)); running=$((running + run)); crashed=$((crashed + cr))
    total_execs=$((total_execs + ex))
    detail="$detail | $t=done:$fin/$WORKERS run:$run crash:$cr waiting:$other execs:$ex corpus:$co artifacts:$ar"
  done
  printf '[%s] elapsed=%ss/%ss remaining=%ss | tasks done=%d/%d running=%d crash=%d | execs_total=%s%s\n' \
    "$(date '+%Y-%m-%d %H:%M:%S')" "$elapsed" "$DURATION" "$left" \
    "$finished" "$TOTAL_TASKS" "$running" "$crashed" "$total_execs" "$detail" >>"$JOURNAL"
}

draw_dashboard() {
  now=$(date +%s)
  elapsed=$((now - START))
  [ "$elapsed" -lt 0 ] && elapsed=0
  left=$((DURATION - elapsed))
  [ "$left" -lt 0 ] && left=0
  pct=$((DURATION > 0 ? elapsed * 100 / DURATION : 100))
  [ "$pct" -gt 100 ] && pct=100

  printf '\033[2J\033[H'
  printf '=== NAKAMOTO-Q FUZZING — live journal (local, no network) ===\n'
  printf 'Start %s | elapsed %ss | remaining %ss | progress %d%%\n' \
    "$START_HUMAN" "$elapsed" "$left" "$pct"
  printf 'Tasks: %d (4 targets x %d workers) | Journal: %s\n' \
    "$TOTAL_TASKS" "$WORKERS" "$JOURNAL"
  printf 'Final report: %s\n\n' "$REPORT"
  printf '%-10s %-18s %8s %11s %10s %9s %10s %9s\n' \
    "TARGET" "WORKERS (done/run/cr)" "EXECS" "EXEC/S" "CORPUS" "ARTIFACTS" "REMAINING" "DURATION"

  finished=0; running=0; crashed=0; other=0
  total_execs=0; total_art=0; total_rate=0
  for t in $TARGETS; do
    set -- $(target_summary "$t")
    fin=$1; run=$2; cr=$3; ot=$4
    ex=$(target_execs "$t")
    rt=$(target_rate "$t")
    co=$(target_corpus "$t")
    ar=$(target_artifacts "$t")
    finished=$((finished + fin)); running=$((running + run)); crashed=$((crashed + cr))
    other=$((other + ot)); total_execs=$((total_execs + ex)); total_art=$((total_art + ar))
    total_rate=$((total_rate + rt))
    rem=$((WORKERS - fin - run - cr - ot))
    if [ "$cr" -gt 0 ]; then
      state="$fin/$run/$cr *"
    else
      state="$fin/$run/$cr"
    fi
    printf '%-10s %-18s %8s %11s %10s %9s %10d %9ss\n' \
      "$t" "$state" "$ex" "$rt" "$co" "$ar" "$rem" "$elapsed"
  done
  printf '\nTasks: %d/%d done | %d running | %d crash | %d remaining (waiting/stopped: %d)\n' \
    "$finished" "$TOTAL_TASKS" "$running" "$crashed" \
    "$((TOTAL_TASKS - finished - running - crashed - other))" "$other"
  printf 'Total executions: %s | Cumulative rate: %s exec/s | Artifacts: %s\n' \
    "$total_execs" "$total_rate" "$total_art"
  printf 'Next update in %ss — Ctrl+C to stop cleanly.\n' "$REFRESH"
}

write_report() {
  END=$(date +%s)
  END_HUMAN=$(date '+%Y-%m-%d %H:%M:%S')
  ACTUAL=$((END - START))
  FINISHED=0; CRASHED=0; TOTAL_EXECS=0; TOTAL_ART=0
  {
    echo "FUZZING REPORT — NAKAMOTO-Q / Bitquantique (BQT)"
    echo "Start               : $START_HUMAN"
    echo "End                 : $END_HUMAN"
    echo "Requested duration  : ${DURATION}s"
    echo "Elapsed duration    : ${ACTUAL}s"
    echo "Mode                : local only (no network)"
    echo "Workers             : $WORKERS per target ($TOTAL_TASKS tasks)"
    echo "Interrupted         : $([ "$INTERRUPTED" = "1" ] && echo YES || echo NO)"
    echo "Targets             : $TARGETS"
    echo "Disposable build    : $BUILD"
    echo "Journal             : $JOURNAL"
    echo ""
    printf '%-10s %9s %12s %10s %8s %8s %8s\n' \
      "TARGET" "WORKERS" "EXECS" "EXEC/S" "CORPUS" "ARTIFACT" "CRASH"
  } >"$REPORT"
  for t in $TARGETS; do
    set -- $(target_summary "$t")
    fin=$1; run=$2; cr=$3; ot=$4
    ex=$(target_execs "$t")
    rt=$(target_rate "$t")
    co=$(target_corpus "$t")
    ar=$(target_artifacts "$t")
    TOTAL_EXECS=$((TOTAL_EXECS + ex))
    TOTAL_ART=$((TOTAL_ART + ar))
    FINISHED=$((FINISHED + fin))
    CRASHED=$((CRASHED + cr + ot))
    printf '%-10s %9s %12s %10s %8s %8s %8s\n' \
      "$t" "$fin/$WORKERS" "$ex" "$rt" "$co" "$ar" "$cr/$ot" >>"$REPORT"
  done
  {
    echo ""
    echo "Total executions    : $TOTAL_EXECS"
    echo "Total artifacts     : $TOTAL_ART"
    echo "Tasks done          : $FINISHED/$TOTAL_TASKS"
    echo "Tasks crashed       : $CRASHED/$TOTAL_TASKS"
    echo ""
    if [ "$INTERRUPTED" = "1" ]; then
      echo "VERDICT: INTERRUPTED — restart to finish the planned duration."
    elif [ "$CRASHED" -eq 0 ] && [ "$TOTAL_ART" -eq 0 ] && [ "$FINISHED" -eq "$TOTAL_TASKS" ]; then
      echo "VERDICT: OK — no crash/timeout/OOM/leak on the $TOTAL_TASKS tasks."
    else
      echo "VERDICT: REVIEW — artifacts or abnormal exit."
      echo "Artifacts: $ART/"
    fi
    echo "Detailed logs       : $LOGS/"
  } >>"$REPORT"
}

cleanup() {
  INTERRUPTED=1
  for t in $TARGETS; do
    w=1
    while [ "$w" -le "$WORKERS" ]; do
      pid=$(cat "$PIDS/$t.$w" 2>/dev/null)
      if [ -n "$pid" ]; then
        pkill -TERM -P "$pid" 2>/dev/null || true
        kill -TERM "$pid" 2>/dev/null || true
      fi
      w=$((w + 1))
    done
  done
  wait 2>/dev/null
  write_report
  printf '\n\nInterrupted. Report written: %s\n' "$REPORT"
  exit 130
}
trap cleanup INT TERM

LAST_JOURNAL=0
while :; do
  NOW=$(date +%s)
  ELAPSED=$((NOW - START))
  ALIVE=0
  for t in $TARGETS; do
    w=1
    while [ "$w" -le "$WORKERS" ]; do
      pid=$(cat "$PIDS/$t.$w" 2>/dev/null)
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then ALIVE=$((ALIVE + 1)); fi
      w=$((w + 1))
    done
  done
  if [ "$ELAPSED" -ge $((DURATION + 30)) ]; then
    for t in $TARGETS; do
      w=1
      while [ "$w" -le "$WORKERS" ]; do
        pid=$(cat "$PIDS/$t.$w" 2>/dev/null)
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
          pkill -TERM -P "$pid" 2>/dev/null || true
          kill "$pid" 2>/dev/null || true
        fi
        w=$((w + 1))
      done
    done
  fi
  if [ "$ALIVE" -eq 0 ]; then break; fi
  draw_dashboard
  if [ $((NOW - LAST_JOURNAL)) -ge 60 ]; then
    log_journal
    LAST_JOURNAL=$NOW
  fi
  sleep "$REFRESH"
done
wait 2>/dev/null

write_report
log_journal
draw_dashboard
printf '\n\n========== FINAL REPORT ==========\n'
cat "$REPORT"
exit 0
