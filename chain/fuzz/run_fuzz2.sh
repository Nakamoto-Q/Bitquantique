#!/bin/bash
# Fuzzing-2 (NAKAMOTO-Q) — 48 h campaign (default) on build-fuzz2.
# Main target: fuzz_sig2 (hybrid verification ML-DSA-87 + SLH-DSA-SHAKE-256s
# with valid signature + mutations), optionally accompanied by the fast targets
# p2p/tx/block (reusing the Fuzzing-1 corpora in build-fuzz2/corpus/).
#
# Default configuration (recommended mix: 18 fast + 6 sig2 + 1 state = 25 workers):
#   fuzz_p2p=6  fuzz_tx=6  fuzz_block=6  fuzz_sig2=6  fuzz_p2p_state=1
#
# Alternate config (fuzz_sig2 alone, 24 workers):
#   FUZZ2_P2P_WORKERS=0 FUZZ2_TX_WORKERS=0 FUZZ2_BLOCK_WORKERS=0 \
#   FUZZ2_STATE_WORKERS=0 FUZZ2_SIG2_WORKERS=24 ./fuzz/run_fuzz2.sh
#
# Alternate config (4 full targets, 6 workers/target = 24 workers):
#   FUZZ2_STATE_WORKERS=0 FUZZ2_SIG2_WORKERS=6 ./fuzz/run_fuzz2.sh
#
# Variables:
#   FUZZ_DURATION=172800   duration in seconds (48 h by default; 86400 = 24 h)
#   FUZZ_REFRESH=5         dashboard refresh (s)
#   FUZZ_BUILD=<dir>       build directory (default: <chain>/build-fuzz2)
#   FUZZ2_P2P_WORKERS / FUZZ2_TX_WORKERS / FUZZ2_BLOCK_WORKERS / FUZZ2_SIG2_WORKERS /
#   FUZZ2_STATE_WORKERS
#
# Do not modify the Fuzzing-1 files (run_24h.sh, build-fuzz/): campaign
# finished, kept for audit. During the campaign: do not rebuild
# in build-fuzz2 and do not modify this script.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CXX="${CXX:-/usr/local/opt/llvm@22/bin/clang++}"
BUILD="${FUZZ_BUILD:-$ROOT/build-fuzz2}"
DURATION="${FUZZ_DURATION:-172800}"
REFRESH="${FUZZ_REFRESH:-5}"
W_P2P="${FUZZ2_P2P_WORKERS:-6}"
W_TX="${FUZZ2_TX_WORKERS:-6}"
W_BLOCK="${FUZZ2_BLOCK_WORKERS:-6}"
W_SIG2="${FUZZ2_SIG2_WORKERS:-6}"
W_STATE="${FUZZ2_STATE_WORKERS:-1}"

TARGETS=""
add_target() {
  if [ "$2" -gt 0 ] 2>/dev/null; then TARGETS="$TARGETS $1"; fi
}
add_target fuzz_p2p "$W_P2P"
add_target fuzz_tx "$W_TX"
add_target fuzz_block "$W_BLOCK"
add_target fuzz_sig2 "$W_SIG2"
add_target fuzz_p2p_state "$W_STATE"
TARGETS="${TARGETS# }"
if [ -z "$TARGETS" ]; then echo "No workers (empty config)" >&2; exit 2; fi

workers_for() {
  case "$1" in
    fuzz_p2p) echo "$W_P2P" ;;
    fuzz_tx) echo "$W_TX" ;;
    fuzz_block) echo "$W_BLOCK" ;;
    fuzz_sig2) echo "$W_SIG2" ;;
    fuzz_p2p_state) echo "$W_STATE" ;;
    *) echo 0 ;;
  esac
}

max_len_for() {
  case "$1" in
    fuzz_sig2) echo 65536 ;;
    *) echo 1048576 ;;
  esac
}

TOTAL_TASKS=$((W_P2P + W_TX + W_BLOCK + W_SIG2 + W_STATE))
STAMP=$(date +%Y%m%d_%H%M%S)
if [ "$DURATION" -ge 259200 ] 2>/dev/null; then
  LABEL="fuzz72h"
  REPORT_NAME="RAPPORT_FUZZING_2_72H.txt"
  SNAP_NAME="RAPPORT_FUZZING_2_24H.txt"
elif [ "$DURATION" -ge 172800 ] 2>/dev/null; then
  LABEL="fuzz48h"
  REPORT_NAME="RAPPORT_FUZZING_2_48H.txt"
  SNAP_NAME="RAPPORT_FUZZING_2_24H.txt"
elif [ "$DURATION" -ge 86400 ] 2>/dev/null; then
  LABEL="fuzz24h"
  REPORT_NAME="RAPPORT_FUZZING_2_24H.txt"
  SNAP_NAME=""
else
  LABEL="fuzztmp"
  REPORT_NAME="RAPPORT_FUZZING_2.txt"
  SNAP_NAME=""
fi
RUN="$BUILD/${LABEL}_$STAMP"
LOGS="$RUN/logs"
ART="$RUN/artifacts"
PIDS="$RUN/pids"
STATUS_DIR="$RUN/status"
CORPUS="$BUILD/corpus"
JOURNAL="$RUN/journal.log"
REPORT="$RUN/$REPORT_NAME"
SNAPSHOT="$RUN/$SNAP_NAME"
mkdir -p "$LOGS" "$ART" "$PIDS" "$STATUS_DIR" "$CORPUS"

# Integrate the fuzz_p2p seeds into the campaign corpus (idempotent copy).
SEED_DIR="$ROOT/fuzz/seeds/fuzz_p2p"
if [ -d "$SEED_DIR" ]; then
  SEED_COUNT=0
  for seed in "$SEED_DIR"/*; do
    [ -f "$seed" ] || continue
    if cp -f "$seed" "$CORPUS/fuzz_p2p/"; then SEED_COUNT=$((SEED_COUNT + 1)); fi
  done
  printf 'Seeds integrated into corpus: %d (%s -> %s/fuzz_p2p)\n' \
    "$SEED_COUNT" "$SEED_DIR" "$CORPUS" | tee -a "$JOURNAL"
fi

printf '=== FUZZING-2 NAKAMOTO-Q (BQT) — build then start — duration %ss — %d tasks ===\n' \
  "$DURATION" "$TOTAL_TASKS" | tee -a "$JOURNAL"
printf 'Worker plan: p2p=%s tx=%s block=%s sig2=%s state=%s | build=%s\n' \
  "$W_P2P" "$W_TX" "$W_BLOCK" "$W_SIG2" "$W_STATE" "$BUILD" | tee -a "$JOURNAL"

echo "== disposable build ($BUILD) =="
if ! cmake -S "$ROOT" -B "$BUILD" -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_PREFIX_PATH=/usr/local -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DNQ_BUILD_FUZZERS=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >"$RUN/build.log" 2>&1 ||
   ! cmake --build "$BUILD" -j >>"$RUN/build.log" 2>&1; then
  echo "BUILD FAILED — see $RUN/build.log" >&2
  exit 1
fi

START=$(date +%s)
START_HUMAN=$(date '+%Y-%m-%d %H:%M:%S')
printf '=== FUZZING-2 effective start %s — duration %ss — %d tasks (p2p=%s tx=%s block=%s sig2=%s state=%s) ===\n' \
  "$START_HUMAN" "$DURATION" "$TOTAL_TASKS" "$W_P2P" "$W_TX" "$W_BLOCK" "$W_SIG2" "$W_STATE" | tee -a "$JOURNAL"

for t in $TARGETS; do
  mkdir -p "$CORPUS/$t" "$ART/$t"
  max_len=$(max_len_for "$t")
  wmax=$(workers_for "$t")
  w=1
  while [ "$w" -le "$wmax" ]; do
    (
      "$BUILD/$t" "$CORPUS/$t" \
        -max_total_time="$DURATION" -max_len="$max_len" -rss_limit_mb=2048 \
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
WRITTEN_24H=0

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
  wmax=$(workers_for "$t")
  while [ "$w" -le "$wmax" ]; do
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
  wmax=$(workers_for "$t")
  while [ "$w" -le "$wmax" ]; do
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
  wmax=$(workers_for "$t")
  while [ "$w" -le "$wmax" ]; do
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
    wmax=$(workers_for "$t")
    set -- $(target_summary "$t")
    fin=$1; run=$2; cr=$3; other=$4
    ex=$(target_execs "$t")
    co=$(target_corpus "$t")
    ar=$(target_artifacts "$t")
    finished=$((finished + fin)); running=$((running + run)); crashed=$((crashed + cr))
    total_execs=$((total_execs + ex))
    detail="$detail | $t=done:$fin/$wmax run:$run crash:$cr waiting:$other execs:$ex corpus:$co artifacts:$ar"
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
  printf '=== FUZZING-2 NAKAMOTO-Q / BQT — live journal (local, no network) ===\n'
  printf 'Start %s | elapsed %ss | remaining %ss | progress %d%%\n' \
    "$START_HUMAN" "$elapsed" "$left" "$pct"
  printf 'Tasks: %d (p2p=%s tx=%s block=%s sig2=%s state=%s) | Journal: %s\n' \
    "$TOTAL_TASKS" "$W_P2P" "$W_TX" "$W_BLOCK" "$W_SIG2" "$W_STATE" "$JOURNAL"
  printf 'Final report: %s\n\n' "$REPORT"
  printf '%-10s %-18s %8s %11s %10s %9s %10s %9s\n' \
    "TARGET" "WORKERS (done/run/cr)" "EXECS" "EXEC/S" "CORPUS" "ARTIFACTS" "REMAINING" "DURATION"

  finished=0; running=0; crashed=0; other=0
  total_execs=0; total_art=0; total_rate=0
  for t in $TARGETS; do
    wmax=$(workers_for "$t")
    set -- $(target_summary "$t")
    fin=$1; run=$2; cr=$3; ot=$4
    ex=$(target_execs "$t")
    rt=$(target_rate "$t")
    co=$(target_corpus "$t")
    ar=$(target_artifacts "$t")
    finished=$((finished + fin)); running=$((running + run)); crashed=$((crashed + cr))
    other=$((other + ot)); total_execs=$((total_execs + ex)); total_art=$((total_art + ar))
    total_rate=$((total_rate + rt))
    rem=$((wmax - fin - run - cr - ot))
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
  OUT="$1"
  NOW=$(date +%s)
  END_HUMAN=$(date '+%Y-%m-%d %H:%M:%S')
  ACTUAL=$((NOW - START))
  FINISHED=0; CRASHED=0; TOTAL_EXECS=0; TOTAL_ART=0
  {
    echo "FUZZING-2 REPORT — NAKAMOTO-Q / Bitquantique (BQT)"
    echo "Start               : $START_HUMAN"
    echo "End                 : $END_HUMAN"
    echo "Requested duration  : ${DURATION}s"
    echo "Elapsed duration    : ${ACTUAL}s"
    echo "Mode                : local only (no network)"
    echo "Worker plan         : p2p=$W_P2P tx=$W_TX block=$W_BLOCK sig2=$W_SIG2 state=$W_STATE (total $TOTAL_TASKS)"
    echo "Interrupted         : $([ "$INTERRUPTED" = "1" ] && echo YES || echo NO)"
    echo "Targets             : $TARGETS"
    echo "Disposable build    : $BUILD"
    echo "Journal             : $JOURNAL"
    echo ""
    printf '%-10s %9s %12s %10s %8s %8s %8s\n' \
      "TARGET" "WORKERS" "EXECS" "EXEC/S" "CORPUS" "ARTIFACT" "CRASH"
  } >"$OUT"
  for t in $TARGETS; do
    wmax=$(workers_for "$t")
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
      "$t" "$fin/$wmax" "$ex" "$rt" "$co" "$ar" "$cr/$ot" >>"$OUT"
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
  } >>"$OUT"
}

cleanup() {
  INTERRUPTED=1
  for t in $TARGETS; do
    wmax=$(workers_for "$t")
    w=1
    while [ "$w" -le "$wmax" ]; do
      pid=$(cat "$PIDS/$t.$w" 2>/dev/null)
      if [ -n "$pid" ]; then
        pkill -TERM -P "$pid" 2>/dev/null || true
        kill -TERM "$pid" 2>/dev/null || true
      fi
      w=$((w + 1))
    done
  done
  wait 2>/dev/null
  write_report "$REPORT"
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
    wmax=$(workers_for "$t")
    w=1
    while [ "$w" -le "$wmax" ]; do
      pid=$(cat "$PIDS/$t.$w" 2>/dev/null)
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then ALIVE=$((ALIVE + 1)); fi
      w=$((w + 1))
    done
  done
  # Intermediate snapshot at 24 h (campaign of 48 h or more), only once.
  if [ -n "$SNAPSHOT" ] && [ "$WRITTEN_24H" = "0" ] && [ "$ELAPSED" -ge 86400 ] && [ "$ELAPSED" -lt $((DURATION - 30)) ]; then
    write_report "$SNAPSHOT"
    WRITTEN_24H=1
  fi
  if [ "$ELAPSED" -ge $((DURATION + 30)) ]; then
    for t in $TARGETS; do
      wmax=$(workers_for "$t")
      w=1
      while [ "$w" -le "$wmax" ]; do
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

write_report "$REPORT"
log_journal
draw_dashboard
printf '\n\n========== FINAL REPORT ==========\n'
cat "$REPORT"
exit 0
