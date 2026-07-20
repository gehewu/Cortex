// Ghidra Headless Script: FindStringXrefs
// @category CTF
// @author Cortex LLM-CTF-Solver
//
// 定位关键字符串(如 "Correct", "Wrong", "flag", "Success")的引用位置,
// 帮助快速找到 flag 检查点附近的代码。
//
// 用法 (Headless):
//   analyzeHeadless <project_dir> <project_name> \
//     -import <binary> -overwrite \
//     -scriptPath scripts/ghidra \
//     -postScript FindStringXrefs.py \
//     -deleteProject
//
// 用法 (GUI):
//   在 Ghidra CodeBrowser 中通过 Script Manager 运行。
//
// 输出:
//   每个匹配字符串及其引用地址,可用于在反汇编视图跳转定位。

import ghidra.program.model.listing.Data as Data

# 关键字符串模式(可扩展)
KEYWORDS = [
    "flag", "Flag", "FLAG",
    "correct", "Correct", "CORRECT",
    "wrong", "Wrong", "WRONG",
    "success", "Success", "SUCCESS",
    "fail", "Fail", "FAIL",
    "right", "Right", "invalid", "Invalid",
    "try again", "Try again",
    "win", "lose", "Win", "Lose",
    "password", "Password", "secret", "Secret",
    "ctf{", "CTF{",
    "congratulation", "Congratulation",
]

println("[*] Scanning defined strings for keywords: " + ", ".join(KEYWORDS[:6]) + "...")
println("=" * 70)

listing = currentProgram.getListing()
data_iter = listing.getDefinedData(True)

matches = []
while data_iter.hasNext():
    d = data_iter.next()
    if not isinstance(d, Data):
        continue
    if d.getDataType().getName() != "string":
        continue
    val = d.getValue()
    if val is None:
        continue
    sval = str(val)
    for kw in KEYWORDS:
        if kw.lower() in sval.lower():
            matches.append((d.getAddress(), sval, kw))
            break  # 每个字符串只匹配一次

println("[*] Found " + str(len(matches)) + " matching strings")
println("=" * 70)

# 对每个匹配字符串,查找 xref
ref_mgr = currentProgram.getReferenceManager()
for addr, sval, kw in matches:
    refs = ref_mgr.getReferencesTo(addr)
    ref_list = list(refs)
    if not ref_list:
        continue
    println("")
    println("[MATCH] keyword='" + kw + "' string='" + sval[:80] + "'")
    println("        defined at: " + str(addr))
    for ref in ref_list[:10]:  # 最多显示 10 个引用
        from_addr = ref.getFromAddress()
        println("        xref from: " + str(from_addr))

println("")
println("=" * 70)
println("[+] Done. " + str(len(matches)) + " string matches found.")
println("HINT: 用 Ghidra GUI 双击 xref from 地址跳转到引用代码位置。")
println("      在该位置附近下断点,观察比较前的输入变换。")
