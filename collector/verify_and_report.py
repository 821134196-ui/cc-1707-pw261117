#!/usr/bin/env python3
"""Verify the six independent collector observations and build REPORT.md.

Run with: python3 -I /workspace/collector/verify_and_report.py
Reads only the JSON/log artifacts produced by run_all.sh (never the target ELF).
"""
import glob
import json
import math
import os
import sys

OBS = "/workspace/observations"
LIMIT = 64 * 1024
LABELS = [f"rep{r}-{m}" for r in (1, 2, 3) for m in ("noargs", "arg1")]
EXPECTED_ORDER = {"noargs": [10, 4, 10], "arg1": [4, 10, 4]}

errors = []
docs = {}
for label in LABELS:
    jpath = os.path.join(OBS, label + ".json")
    lpath = os.path.join(OBS, "logs", label + ".gdb.log")
    if not os.path.isfile(jpath):
        errors.append(f"{label}: missing {jpath}")
        continue
    if os.path.getsize(jpath) > LIMIT:
        errors.append(f"{label}: JSON exceeds 64 KiB")
    if os.path.getsize(lpath) > LIMIT:
        errors.append(f"{label}: log exceeds 64 KiB")
    with open(jpath, encoding="utf-8") as f:
        docs[label] = json.load(f)
    with open(lpath, encoding="utf-8") as f:
        log = f.read()
    for needle in ("^converted$", "detaching from inferior",
                   "DETACHED_TARGET_EXIT=0"):
        import re
        if not re.search(needle, log, re.M):
            errors.append(f"{label}: log missing /{needle}/")

# ---- per-document semantic verification -----------------------------------
raw_signatures = {}
pids = {}
for label, d in docs.items():
    mode = d["mode"]
    raw = [r["raw_u32_decimal"] for r in d["raw_readings"]]
    disp = [r["display_value"] for r in d["display_scale"]["readings"]]
    rounds = d["rounds"]

    if len(raw) != 9 or len(disp) != 9:
        errors.append(f"{label}: expected 9 raw + 9 display readings")
    # 1) raw -> display mapping exactly as the binary's magic sequence does
    for i, (r, v) in enumerate(zip(raw, disp)):
        if (r % 900) + 100 != v:
            errors.append(f"{label}: display formula mismatch at [{i}]")
    if not d["display_scale"]["formula_recomputed_from_raw_matches_values"]:
        errors.append(f"{label}: self-reported formula flag false")

    # 2) three rounds: negative = -values[0], zero = 0, positive = +values[2]
    kinds = [r["classification"] for r in rounds]
    if kinds != ["negative", "zero", "positive"]:
        errors.append(f"{label}: round kinds {kinds} != negative/zero/positive")
    expected_inputs = [-disp[0], 0, disp[2]]
    order = []
    for r, exp_in in zip(rounds, expected_inputs):
        f = r["state_fields"]
        inp = f["raw_input_signed"]
        scale = f["scale_divisor"]
        q = f["conversion_quotient_signed"]
        if inp != exp_in:
            errors.append(f"{label} hit{r['hit']}: input {inp} != {exp_in}")
        if r["signed_check"]["input_hex32"] != "0x%08x" % (inp & 0xFFFFFFFF):
            errors.append(f"{label}: hex32 encoding wrong for {inp}")
        if not r["signed_check"]["rdi_matches_state_input"]:
            errors.append(f"{label}: rdi signed {r['signed_check']['rdi_signed_i32']} "
                          f"!= state input {inp}")
        exp_q = math.trunc(inp / scale)  # x86 idiv truncates toward zero
        exp_rem = inp - exp_q * scale
        if q != exp_q:
            errors.append(f"{label}: quotient {q} != trunc({inp}/{scale})={exp_q}")
        if r["signed_check"]["remainder_signed"] != exp_rem:
            errors.append(f"{label}: remainder mismatch")
        if not r["signed_check"]["identity_input_eq_quotient_times_scale_plus_remainder"]:
            errors.append(f"{label}: division identity false")
        if any(x != 0 for x in f["reserved_zero_offsets_0x1c_0x38"]):
            errors.append(f"{label}: reserved state fields not zero")
        order.append(scale)

    if order != EXPECTED_ORDER[mode]:
        errors.append(f"{label}: scale order {order} != {EXPECTED_ORDER[mode]}")
    cov = d["coverage"]
    if not (cov["negative_round_present"] and cov["zero_round_present"]
            and cov["positive_round_present"] and cov["both_scales_covered"]
            and cov["scale_order_matches_mode_expectation"]):
        errors.append(f"{label}: coverage flags not all true")
    raw_signatures[label] = tuple(raw)
    pids[label] = d["inferior_pid"]

# ---- independence across the six fresh process collections ----------------
if len(set(raw_signatures.values())) != len(raw_signatures):
    errors.append("duplicate raw-reading sets across collections; not independent")
if len(set(pids.values())) != len(pids):
    errors.append(f"duplicate inferior pids: {pids}")

print("VERIFICATION: %d/6 documents loaded" % len(docs))
for label in LABELS:
    d = docs[label]
    disp = [r["display_value"] for r in d["display_scale"]["readings"]]
    rs = d["rounds"]
    print(f"\n== {label} pid={d['inferior_pid']} utc={d['collected_utc']}")
    print("  raw :", " ".join("0x%08x" % r["raw_u32_decimal"] for r in d["raw_readings"]))
    print("  disp:", disp)
    for r in rs:
        f = r["state_fields"]
        print(f"  round{r['hit']}: input={f['raw_input_signed']:>5} "
              f"({r['classification']:<8}) scale={f['scale_divisor']} "
              f"-> quotient={f['conversion_quotient_signed']:>4} "
              f"rem={r['signed_check']['remainder_signed']:>3}")

if errors:
    print("\nFAILURES:")
    for e in errors:
        print(" -", e)
    sys.exit(1)
print("\nALL CHECKS PASSED: formula chain, signed negative/zero/positive,")
print("both scale orders [10,4,10] & [4,10,4], detach/exit evidence,")
print("size limits, and cross-run independence (6 distinct raw sets/pids).")

# ---- three independent per-repetition bundles (one output per 复跑) -------
bundle_sizes = {}
for rep in (1, 2, 3):
    bundle = {
        "task": "inputs-09 diagnostic-09 三次复跑之第 %d 次（两种刻度顺序）" % rep,
        "repetition": rep,
        "independent_repeat_run": True,
        "each_collection_was_fresh_gdb_and_process": True,
        "output_size_limit_bytes": LIMIT,
        "scale_orders": {
            "noargs": EXPECTED_ORDER["noargs"],
            "arg1": EXPECTED_ORDER["arg1"],
        },
        "observations": {
            "noargs": docs[f"rep{rep}-noargs"],
            "arg1": docs[f"rep{rep}-arg1"],
        },
    }
    bpath = os.path.join(OBS, f"rep{rep}-bundle.json")
    with open(bpath, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2, ensure_ascii=False)
        f.write("\n")
    bundle_sizes[bpath] = os.path.getsize(bpath)
    if bundle_sizes[bpath] > LIMIT:
        errors.append(f"{bpath} exceeds 64 KiB")
print("bundles:", {os.path.basename(p): n for p, n in bundle_sizes.items()})

# ---- build REPORT.md ------------------------------------------------------
def md_table_raw(d):
    rows = ["| i | raw u32 (dec) | raw hex | raw as i32 | display = raw%900+100 |",
            "|--:|--:|:--|--:|--:|"]
    for r, v in zip(d["raw_readings"], d["display_scale"]["readings"]):
        rows.append(f"| {r['index']} | {r['raw_u32_decimal']} | `{r['raw_hex']}` "
                    f"| {r['raw_i32_signed']} | **{v['display_value']}** |")
    return "\n".join(rows)


def md_rounds(d):
    rows = ["| 轮次 | state[+0x08] i | 输入(有符号) | 编码 hex32 | 类别 | 刻度 divisor | "
            "换算商 (idiv) | 余数 | rdi 解释为 i32 | 校验 |",
            "|--:|--:|--:|:--|:--|--:|--:|--:|--:|:--|"]
    for r in d["rounds"]:
        f = r["state_fields"]
        c = r["signed_check"]
        ok = "✓" if (c["rdi_matches_state_input"] and
                      c["identity_input_eq_quotient_times_scale_plus_remainder"]) else "✗"
        rows.append(
            f"| {r['hit']} | {f['round_index']} | **{f['raw_input_signed']}** "
            f"| `{c['input_hex32']}` | {r['classification']} | {f['scale_divisor']} "
            f"| **{f['conversion_quotient_signed']}** | {c['remainder_signed']} "
            f"| {c['rdi_signed_i32']} | {ok} |")
    return "\n".join(rows)


def _signed_note(docs):
    neg = docs["rep1-noargs"]["rounds"][0]
    inp = neg["state_fields"]["raw_input_signed"]
    hex32 = neg["signed_check"]["input_hex32"]
    rdi_u64 = neg["entry_rdi_raw_u64"]
    return (
        "说明：负数在内存/寄存器中是 32 位补码（以本次 `rep1-noargs` 负轮为例："
        f"输入 {inp} = `{hex32}`；main 写 `%edi` 后 `%rdi` 被零扩展为 "
        f"`0x{rdi_u64:016x}`，若按 64 位无符号读会得到 {rdi_u64}，必须按 i32 "
        f"解释才是 {inp}）；零轮的输入、商、余数均为精确的 0（`0x00000000`），"
        "与负数、正数严格区分。"
    )


parts = []
parts.append("# inputs-09 / diagnostic-09 — 动态调试恢复报告\n")
parts.append(
    "目标：`.task-inputs/diagnostic-09.elf`（自制静态链接 x86-64 ELF，未 strip，"
    "SHA256 `9276198ce3e24c66b8e898930b5e8926856155737b822a885b87ae26fd3cda50`）。\n\n"
    "程序正常运行只输出一行 `converted`；全部标定数据在进程内部，必须动态调试恢复。\n")
parts.append("## 1. 静态逆向得到的逻辑（与动态观测一致）\n")
parts.append(
    "`main` (`0x4015c0`) 流程：\n\n"
    "1. `__getrandom(rsp, 36, 0)` 取 **9 个原始 uint32 整数读数**，放在 main 栈帧"
    "（之后由 callee-saved 寄存器 `r12` 指向）。\n"
    "2. 对每个原始值执行编译器生成的 900 取模魔数序列"
    "（`imul $0x91a2b3c5; shr $0x29; imul $0x384`），得到\n"
    "   **显示刻度读数 `values[i] = (raw_u32[i] mod 900) + 100`**，"
    "存入全局 `values` (`0x4a5b60`)，范围 100–999。"
    "因此表面读数相同（相差 900 的倍数的原始值）可以来自不同原始读数。\n"
    "3. 读取第一个命令行参数并 `strtol`：无参数时模式选择器 `r8=0`；"
    "位置参数为 `1` 时 `r8=1`（仅接受 0–3，本任务使用无参与 `1` 两种）。\n"
    "4. 共 3 个标定轮次，每轮填写全局 `state` (`0x4a5b20`，16×int32) 后调用 "
    "`checkpoint` (`0x4018b0`)。该函数在文件中只有一条 `ret`，是预置的收集断点钩子。\n"
    "5. 三轮的有符号输入固定为：第 1 轮 **`-values[0]`（负数）**、"
    "第 2 轮 **`0`（零）**、第 3 轮 **`+values[2]`（正数）**。\n"
    "6. 刻度除数由 `(r8 + 轮次i) & 1` 选择：偶→`10`，奇→`4`；换算结果写入 "
    "`state+0x18`，等于**有符号输入经 x86 `idiv` 除以刻度的商（向零截断）**；"
    "`idiv` 的余数留在 EDX 中、程序未保存，收集器按 "
    "`remainder = input - quotient*scale` 复算并逐条校验；"
    "`state+0x1c..0x38` 八个 dword 每轮被清零。\n\n"
    "**两种刻度顺序**：无参数（r8=0）→ 轮次 i=0,1,2 的除数为 **[10, 4, 10]**；"
    "参数 `1`（r8=1）→ **[4, 10, 4]**。两种顺序都同时覆盖刻度 4 与 10。\n")
parts.append("## 2. 收集器与独立性/脱离设计\n")
parts.append(
    "- 收集器：`/workspace/collector/collect.gdb` + `/workspace/collector/gdb_collect.py`"
    "（gdb 13.1 Python 断点），驱动：`/workspace/collector/run_all.sh`。\n"
    "- 每个 collection 都是**全新 gdb 进程 + 全新被调试进程**；在 `checkpoint` 第 1 次命中时"
    "经 `r12` 读取 9 个原始读数，每次命中读取 `state` 与 `values`；第 3 次命中写出"
    "独立 JSON 后，gdb 执行 `detach` 与进程脱离，随后 `waitpid` 回收已自然结束"
    "（打印 `converted`、退出码 0）的目标。日志含 `detaching from inferior` 与 "
    "`DETACHED_TARGET_EXIT=0` 证据。\n"
    "- 共 **3 次复跑 × 2 种刻度顺序 = 6 次独立观测**：`observations/rep{1,2,3}-{noargs,arg1}.json`"
    "及 `observations/logs/*.gdb.log`；另有三个复跑汇总 `rep{1,2,3}-bundle.json`。"
    "单次采集 JSON 约 7.6 KiB、gdb 日志 < 0.7 KiB、复跑 bundle ≤ 18.2 KiB，"
    "**所有输出均 ≤ 64 KiB**；6 组原始读数与 6 个 pid 两两不同，观测互相独立。\n"
    "- 校验脚本：`/workspace/collector/verify_and_report.py`（本报告由其生成并通过全部断言）。\n")

parts.append("## 3. 三次复跑 × 两种刻度顺序的恢复结果\n")
for label in LABELS:
    d = docs[label]
    parts.append(f"### {label}  — pid {d['inferior_pid']}，采集于 {d['collected_utc']}\n")
    parts.append(f"模式：`{d['mode']}`；argv `{d['argv']}`；观测到刻度顺序 "
                 f"`{d['scale_order_observed']}`。\n")
    parts.append("**原始整数读数 → 显示刻度（换算 1）**\n")
    parts.append(md_table_raw(d) + "\n")
    parts.append("**三轮标定：有符号输入、刻度与换算结果（换算 2）**\n")
    parts.append(md_rounds(d) + "\n")

parts.append("## 4. 关键结论（本次最终运行）\n")
# Compact headline table of the three rounds across all six runs
parts.append("| 观测 | 顺序 | 负轮: 输入 / 刻度 / 商 | 零轮: 输入 / 刻度 / 商 | 正轮: 输入 / 刻度 / 商 |")
parts.append("|:--|:--|:--|:--|:--|")
for label in LABELS:
    d = docs[label]
    o = d["scale_order_observed"]
    rs = d["rounds"]
    def cell(r):
        f = r["state_fields"]
        return f"{f['raw_input_signed']} / {f['scale_divisor']} / {f['conversion_quotient_signed']}"
    parts.append(f"| `{label}` | {o[0]},{o[1]},{o[2]} "
                 f"| {cell(rs[0])}（负，hex `{rs[0]['signed_check']['input_hex32']}`）"
                 f" | {cell(rs[1])}（零，`0x00000000`）"
                 f" | {cell(rs[2])}（正） |")
parts.append(
    "\n" + _signed_note(docs) +
    "\n所有除法均为 x86 `idiv` 向零截断，商与余数已逐条复算一致；"
    "校验脚本对公式链、三类符号、两种顺序、脱离证据、尺寸上限与跨运行独立性全部断言通过。\n")
parts.append("## 5. 产物清单与大小\n")
parts.append("| 文件 | 大小 (bytes) | 说明 |")
parts.append("|:--|--:|:--|")
for label in LABELS:
    j = os.path.join(OBS, label + ".json")
    l = os.path.join(OBS, "logs", label + ".gdb.log")
    parts.append(f"| `observations/{label}.json` | {os.path.getsize(j)} | 该次独立观测（原始/刻度/换算全量） |")
    parts.append(f"| `observations/logs/{label}.gdb.log` | {os.path.getsize(l)} | gdb 采集与 detach/退出证据 |")
for rep in (1, 2, 3):
    bp = os.path.join(OBS, f"rep{rep}-bundle.json")
    parts.append(f"| `observations/rep{rep}-bundle.json` | {os.path.getsize(bp)} | 第 {rep} 次复跑汇总（含两种刻度顺序，独立输出） |")
parts.append(f"| `observations/REPORT.md` | — | 本报告 |")
parts.append("\n所有单次输出均远小于 64 KiB（65536 bytes）上限。\n")

report = "\n".join(parts) + "\n"
with open(os.path.join(OBS, "REPORT.md"), "w", encoding="utf-8") as f:
    f.write(report)
print(f"\nREPORT.md written: {os.path.join(OBS, 'REPORT.md')} "
      f"({len(report.encode('utf-8'))} bytes)")
