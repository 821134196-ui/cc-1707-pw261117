#!/usr/bin/env bash
# Independent three-repetition x two-scale-order collection for
# diagnostic-09.elf (task inputs-09).
#
# For each repetition R=1..3 we launch TWO fresh gdb collectors:
#   * mode noargs : ./diagnostic-09.elf            (selector r8=0, order 10,4,10)
#   * mode arg1   : ./diagnostic-09.elf 1          (selector r8=1, order  4,10,4)
# Every collection is a brand-new gdb process + brand-new inferior; the gdb
# collector detaches after the 3rd checkpoint hit. Each collection writes one
# JSON observation and one gdb log, each strictly below 64 KiB.
set -u
umask 022

BIN=/workspace/.task-inputs/diagnostic-09.elf
COLL_DIR=/workspace/collector
OUT_DIR=/workspace/observations
LOG_DIR="$OUT_DIR/logs"
LIMIT=$((64 * 1024))

mkdir -p "$LOG_DIR"
SHA=$(sha256sum "$BIN" | awk '{print $1}')
echo "binary=$BIN sha256=$SHA"

fail=0
for rep in 1 2 3; do
  for mode in noargs arg1; do
    label="rep${rep}-${mode}"
    json="$OUT_DIR/${label}.json"
    log="$LOG_DIR/${label}.gdb.log"

    if [ "$mode" = "noargs" ]; then
      argv_json="[\"$BIN\"]"
      extra_args=()
    else
      argv_json="[\"$BIN\",\"1\"]"
      extra_args=(1)
    fi

    rm -f "$json" "$json.tmp"

    COLLECT_LABEL="$label" \
    COLLECT_MODE="$mode" \
    COLLECT_REP="$rep" \
    COLLECT_OUT="$json" \
    COLLECT_ARGV="$argv_json" \
    COLLECT_BIN="$BIN" \
    COLLECT_BIN_SHA256="$SHA" \
      gdb -q -batch -nx -x "$COLL_DIR/collect.gdb" \
        --args "$BIN" "${extra_args[@]}" > "$log" 2>&1
    rc=$?

    jbytes=$(stat -c '%s' "$json" 2>/dev/null || echo 0)
    lbytes=$(stat -c '%s' "$log" 2>/dev/null || echo 0)
    status=OK
    [ "$rc" -eq 0 ] || status="GDB-RC=$rc"
    [ "$jbytes" -gt 0 ] || status="${status} NO-JSON"
    [ "$jbytes" -le "$LIMIT" ] || status="${status} JSON>64K"
    [ "$lbytes" -le "$LIMIT" ] || status="${status} LOG>64K"
    # The collector detaches after the 3rd hit; the detached inferior then
    # resumes and prints "converted". Poll the log to absorb scheduling delay.
    converted=0
    for _ in $(seq 1 50); do
      if grep -q '^converted$' "$log" 2>/dev/null; then converted=1; break; fi
      sleep 0.1
    done
    [ "$converted" -eq 1 ] || status="${status} NO-CONVERTED-LINE"
    grep -q 'detaching from inferior' "$log" || status="${status} NO-DETACH-LOG"
    grep -q 'DETACHED_TARGET_EXIT=0' "$log" || status="${status} NO-CLEAN-EXIT"

    printf '%-16s gdb_rc=%d json=%6d B log=%6d B  %s\n' \
      "$label" "$rc" "$jbytes" "$lbytes" "$status"
    [ "$status" = OK ] || fail=1
  done
done

echo "---- leftover processes after collection ----"
pgrep -a -f 'diagnostic-09.elf' || echo "no diagnostic-09 process left"
pgrep -a gdb || echo "no gdb process left"
echo "zombie diagnostic-09 entries: $(ps -eo stat,comm | awk '$1 ~ /Z/ && $2 ~ /diagnostic/ {n++} END{print n+0}')"

if [ "$fail" -ne 0 ]; then
  echo "RUN_ALL: one or more collections failed" >&2
  exit 1
fi

echo "---- verify observations and regenerate REPORT.md + bundles ----"
python3 -I /workspace/collector/verify_and_report.py || fail=1

if [ "$fail" -ne 0 ]; then
  echo "RUN_ALL: verification/report failed" >&2
  exit 1
fi
echo "RUN_ALL: all 6 collections verified; report and 3 bundles regenerated; every artifact <= 64 KiB"
