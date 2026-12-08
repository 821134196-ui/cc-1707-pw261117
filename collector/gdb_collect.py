#!/usr/bin/env python3
# gdb Python collector for diagnostic-09.elf (task inputs-09).
#
# Loaded by collect.gdb inside a `gdb -batch -x collect.gdb --args <elf> [arg]`
# session. A breakpoint is planted at `checkpoint` (0x4018b0), which in the
# binary is a single `ret` hook: main() fills the global `state` struct
# (0x4a5b20, 64 bytes) before every call and never modifies it afterwards.
#
# At each of the 3 hits we snapshot:
#   * the 9 raw uint32 readings left by __getrandom on main's stack, addressed
#     by the callee-saved register r12 (== main's frame buffer base);
#   * the 9 display-scale readings in global `values` (0x4a5b60);
#   * the 16 signed dwords of `state`, including the signed round input
#     (negative / zero / positive), the scale divisor (4 or 10) and the
#     signed truncated quotient (the conversion result).
#
# After the 3rd hit the observation JSON is written and the gdb script calls
# `detach`, so the collector disconnects from the inferior instead of killing
# it; the process then runs `checkpoint`'s ret, prints "converted" and exits.

import gdb
import json
import os
import struct
from datetime import datetime, timezone

STATE_ADDR = 0x4A5B20      # struct state { int dword[16]; }  (ends at 0x4a5b60)
VALUES_ADDR = 0x4A5B60     # int values[9]
CHECKPOINT_ADDR = 0x4018B0

OUT_PATH = os.environ["COLLECT_OUT"]
LABEL = os.environ.get("COLLECT_LABEL", "unknown")
MODE = os.environ.get("COLLECT_MODE", "unknown")
REP = int(os.environ.get("COLLECT_REP", "0"))
ARGV_JSON = os.environ.get("COLLECT_ARGV", "[]")
BIN_SHA256 = os.environ.get("COLLECT_BIN_SHA256", "")
BIN_PATH = os.environ.get("COLLECT_BIN", "")


def u32(addr):
    return int.from_bytes(gdb.selected_inferior().read_memory(addr, 4), "little")


def i32(addr):
    v = u32(addr)
    return v - (1 << 32) if v >= (1 << 31) else v


def i32_from_bytes(b):
    (v,) = struct.unpack("<i", b)
    return v


class CheckpointCollector(gdb.Breakpoint):
    def __init__(self):
        super().__init__("*0x%x" % CHECKPOINT_ADDR,
                         type=gdb.BP_BREAKPOINT, internal=False)
        self.rounds = []
        self.raw_u32 = None
        self.values = None
        self.doc_written = False
        self.pid = None

    def stop(self):
        inf = gdb.selected_inferior()
        if self.pid is None:
            self.pid = inf.pid
        r12 = int(gdb.parse_and_eval("$r12"))
        rdi_raw = int(gdb.parse_and_eval("$rdi"))
        # main passes each round's input in %edi (a 32-bit int); writing %edi
        # zero-extends into %rdi, so interpret the low 32 bits as signed int.
        rdi_u32 = rdi_raw & 0xFFFFFFFF
        rdi_signed_i32 = rdi_u32 - (1 << 32) if rdi_u32 >= (1 << 31) else rdi_u32

        # Raw integer readings: 9 x uint32 from the getrandom stack buffer.
        if self.raw_u32 is None:
            raw_bytes = bytes(inf.read_memory(r12, 36))
            self.raw_u32 = list(struct.unpack("<9I", raw_bytes))
            self.raw_i32 = [i32_from_bytes(raw_bytes[4 * i:4 * i + 4])
                            for i in range(9)]

        # Display-scale readings produced by main: values[i] = raw % 900 + 100.
        if self.values is None:
            vb = bytes(inf.read_memory(VALUES_ADDR, 36))
            self.values = list(struct.unpack("<9i", vb))

        sb = bytes(inf.read_memory(STATE_ADDR, 64))
        state = list(struct.unpack("<16i", sb))
        state_hex = ["0x%08x" % (x & 0xFFFFFFFF) for x in state]

        round_index = state[2]
        input_signed = state[3]
        scale = state[4]
        quotient = state[6]
        remainder = input_signed - quotient * scale  # idiv remainder (trunc)

        if input_signed < 0:
            kind = "negative"
        elif input_signed == 0:
            kind = "zero"
        else:
            kind = "positive"

        self.rounds.append({
            "hit": len(self.rounds) + 1,
            "state_round_index_field": round_index,
            "checkpoint_address": "0x%x" % CHECKPOINT_ADDR,
            "entry_rdi_raw_u64": rdi_raw,
            "entry_rdi_low32_hex": "0x%08x" % rdi_u32,
            "entry_rdi_interpreted_signed_i32": rdi_signed_i32,
            "state_dwords_hex": state_hex,
            "state_fields": {
                "count_or_magic_0": state[0],
                "flag_1": state[1],
                "round_index": state[2],
                "raw_input_signed": input_signed,
                "scale_divisor": scale,
                "flag_5": state[5],
                "conversion_quotient_signed": quotient,
                "reserved_zero_offsets_0x1c_0x38": state[7:16],
            },
            "classification": kind,
            "signed_check": {
                "input_decimal": input_signed,
                "input_hex32": "0x%08x" % (input_signed & 0xFFFFFFFF),
                "rdi_signed_i32": rdi_signed_i32,
                "rdi_matches_state_input": rdi_signed_i32 == input_signed,
                "quotient_decimal": quotient,
                "remainder_signed": remainder,
                "identity_input_eq_quotient_times_scale_plus_remainder":
                    input_signed == quotient * scale + remainder,
            },
        })

        gdb.write("[collector:%s] hit %d/3 pid=%d round=%d input=%d (%s) "
                  "scale=%d quotient=%d rem=%d\n"
                  % (LABEL, len(self.rounds), self.pid, round_index,
                     input_signed, kind, scale, quotient, remainder))

        if len(self.rounds) >= 3:
            self._write_document()
            self.doc_written = True
            return True  # stop gdb; collect.gdb calls finalize() -> detach
        return False      # auto-continue to next checkpoint hit

    def _write_document(self):
        formula_ok = all(
            (self.raw_u32[i] % 900) + 100 == self.values[i]
            for i in range(9)
        )
        orders = [r["state_fields"]["scale_divisor"] for r in self.rounds]
        kinds = [r["classification"] for r in self.rounds]
        doc = {
            "task": "inputs-09 diagnostic-09 calibration dynamic recovery",
            "label": LABEL,
            "repetition": REP,
            "mode": MODE,
            "argv": json.loads(ARGV_JSON),
            "invocation_note": (
                "no first argument -> argv[1] absent -> mode selector r8=0, "
                "scale order for rounds i=0,1,2 is [10,4,10]"
                if MODE == "noargs"
                else "first positional argument '1' -> strtol -> r8=1, "
                     "scale order for rounds i=0,1,2 is [4,10,4]"
            ),
            "binary": {
                "path": BIN_PATH,
                "sha256": BIN_SHA256,
                "type": "ELF64 x86-64 statically linked EXEC, not stripped",
            },
            "collector": {
                "method": "gdb Python breakpoint at checkpoint (0x4018b0)",
                "gdb_version": gdb.VERSION,
                "script": "/workspace/collector/collect.gdb",
                "raw_buffer_location": "main stack frame, address held in r12 "
                                       "at checkpoint entry (36 bytes)",
                "detach_after_collection": True,
                "checkpoint_hits_observed": len(self.rounds),
            },
            "collected_utc": datetime.now(timezone.utc).isoformat(),
            "inferior_pid": self.pid,
            "raw_readings": [
                {
                    "index": i,
                    "raw_u32_decimal": self.raw_u32[i],
                    "raw_hex": "0x%08x" % self.raw_u32[i],
                    "raw_i32_signed": self.raw_i32[i],
                }
                for i in range(9)
            ],
            "display_scale": {
                "mapping": "display[i] = (raw_u32[i] mod 900) + 100",
                "modulus": 900,
                "offset": 100,
                "values_address": "0x4a5b60 <values>",
                "readings": [
                    {"index": i, "display_value": self.values[i]}
                    for i in range(9)
                ],
                "formula_recomputed_from_raw_matches_values": formula_ok,
            },
            "rounds": self.rounds,
            "scale_order_observed": orders,
            "coverage": {
                "negative_round_present": "negative" in kinds,
                "zero_round_present": "zero" in kinds,
                "positive_round_present": "positive" in kinds,
                "scales_observed": sorted(set(orders)),
                "both_scales_covered": set(orders) == {4, 10},
                "scale_order_matches_mode_expectation":
                    orders == ([10, 4, 10] if MODE == "noargs" else [4, 10, 4]),
            },
            "independence_note": "Fresh gdb session and fresh process for this "
                                 "collection; getrandom yields independent raw "
                                 "readings; this file is the sole observation "
                                 "for label %s." % LABEL,
        }
        tmp = OUT_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp, OUT_PATH)
        gdb.write("[collector:%s] wrote %s (%d bytes)\n"
                  % (LABEL, OUT_PATH, os.path.getsize(OUT_PATH)))


bp = CheckpointCollector()


def finalize():
    # Called from collect.gdb after `run` returns at the 3rd hit.
    # The observation is already on disk. We now release the debugging
    # relationship (detach) and then reap the detached inferior, which resumes
    # on its own, prints "converted" and exits 0. The collector never stays
    # attached and leaves no traced/zombie target behind.
    import os
    try:
        if bp.doc_written and bp.pid is not None:
            gdb.write("[collector:%s] detaching from inferior pid=%d\n"
                      % (LABEL, bp.pid))
            gdb.execute("detach")
            gdb.write("[collector:%s] detached; reaping natural exit\n" % LABEL)
            try:
                wpid, status = os.waitpid(bp.pid, 0)
                code = os.waitstatus_to_exitcode(status)
                gdb.write("[collector:%s] DETACHED_TARGET_EXIT=%d "
                          "(pid=%d reaped by collector)\n" % (LABEL, code, wpid))
            except OSError as exc:
                gdb.write("[collector:%s] waitpid after detach failed: %r\n"
                          % (LABEL, exc))
    finally:
        gdb.execute("quit")
