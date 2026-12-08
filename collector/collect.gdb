# gdb command script for one independent diagnostic-09 collection.
# Environment variables COLLECT_LABEL / COLLECT_MODE / COLLECT_REP /
# COLLECT_OUT / COLLECT_ARGV / COLLECT_BIN / COLLECT_BIN_SHA256 are provided
# by run_all.sh. The inferior (and its argv) are supplied via gdb --args.
set pagination off
set confirm off
set print address on
set print thread-events off
set disable-randomization off
source /workspace/collector/gdb_collect.py
run
python finalize()
