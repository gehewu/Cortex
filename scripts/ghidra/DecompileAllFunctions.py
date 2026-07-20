// Ghidra Headless Script: DecompileAllFunctions
// @category CTF
// @author Cortex LLM-CTF-Solver
//
// 反编译当前程序的所有函数并写入指定输出文件。
//
// 用法 (Headless):
//   analyzeHeadless <project_dir> <project_name> \
//     -import <binary> -overwrite \
//     -scriptPath scripts/ghidra \
//     -postScript DecompileAllFunctions.py <output_path.c> \
//     -deleteProject
//
// 用法 (GUI):
//   在 Ghidra CodeBrowser 中: File -> Configure -> Script Directories
//   添加本脚本所在目录,然后 Script Manager 运行,参数为输出文件路径。
//
// 输出格式:
//   // ====== Function: <name> @ <entry_point> ======
//   <decompiled C code>
//
//   // ====== Function: <name2> @ <entry_point2> ======
//   ...

import ghidra.app.decompiler.DecompInterface
import ghidra.app.decompiler.DecompileOptions
import ghidra.util.task.ConsoleTaskMonitor
import java.io.File as File

# 初始化反编译器
deco = DecompInterface()
deco.setOptions(DecompileOptions())
deco.openProgram(currentProgram)
monitor = ConsoleTaskMonitor()

# 获取输出路径(第一个脚本参数,默认 decompiled.c)
out_path = getScriptArgs()[0] if len(getScriptArgs()) > 0 else "decompiled.c"
out_path = File(out_path).getAbsolutePath()

println("[*] Output file: " + out_path)
f_out = open(out_path, "w", encoding="utf-8")

# 遍历所有函数
fm = currentProgram.getFunctionManager()
funcs = list(fm.getFunctions(True))
total = len(funcs)
println("[*] Total functions: " + str(total))

count = 0
failed = 0
for i, func in enumerate(funcs):
    try:
        result = deco.decompileFunction(func, 60, monitor)
        if result and result.decompileCompleted():
            f_out.write("// ====== Function: " + func.getName() + " @ " + str(func.getEntryPoint()) + " ======\n")
            f_out.write(result.getDecompiledFunction().getC())
            f_out.write("\n\n")
            count += 1
        else:
            f_out.write("// FAILED to decompile " + func.getName() + " @ " + str(func.getEntryPoint()) + "\n\n")
            failed += 1
    except Exception as e:
        f_out.write("// EXCEPTION decompiling " + func.getName() + ": " + str(e) + "\n\n")
        failed += 1

    # 进度报告(每 50 个函数)
    if (i + 1) % 50 == 0:
        println("[*] Progress: " + str(i + 1) + "/" + str(total))

f_out.close()
println("[+] Done: " + str(count) + "/" + str(total) + " succeeded, " + str(failed) + " failed")
println("[+] Output written to: " + out_path)
println("DECOMPILE_ALL_DONE: " + str