package io.github.topdeepsk.dexobfuscator.frontend;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.DexFile;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.core.exception.DexObfuscatorException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * 单 DEX 文件只读加载器，直接基于 Google smali-dexlib2 解析字节码与版本信息，不经由 Smali 文本中转。
 */
public final class DexLoader {

    private DexLoader() {
    }

    /**
     * 以只读方式加载单个 DEX 文件为 DexUnit。
     *
     * @param dexPath     DEX 文件路径
     * @param entryName   单元名称（如 classes.dex）
     * @param diagnostics 诊断收集器（可空）
     * @return 解析后的 DexUnit
     */
    public static DexUnit loadUnit(Path dexPath, String entryName, DiagnosticCollector diagnostics) {
        if (dexPath == null || !Files.isRegularFile(dexPath)) {
            throw new DexObfuscatorException("FRONT_FILE_NOT_FOUND", "DEX 输入文件不存在或非普通文件：" + dexPath);
        }
        try {
            long fileSize = Files.size(dexPath);
            // 传入 null Opcodes 由 dexlib2 自动根据 DEX 文件头版本号识别实际 Opcodes
            DexBackedDexFile dexFile = DexFileFactory.loadDexFile(dexPath.toFile(), null);
            return wrapDexFile(dexFile, dexPath, entryName == null ? dexPath.getFileName().toString() : entryName, fileSize, diagnostics);
        } catch (IOException ex) {
            throw new DexObfuscatorException("FRONT_LOAD_IO", "读取 DEX 文件失败：" + dexPath + "，原因：" + ex.getMessage(), ex);
        } catch (RuntimeException ex) {
            if (ex instanceof DexObfuscatorException dexEx) {
                throw dexEx;
            }
            throw new DexObfuscatorException("FRONT_LOAD_PARSE", "解析 DEX 文件格式失败：" + dexPath + "，原因：" + ex.getMessage(), ex);
        }
    }

    /**
     * 加载单个 DEX 文件为 DexApplication。
     *
     * @param dexPath     DEX 文件路径
     * @param diagnostics 诊断收集器（可空）
     * @return 应用视图
     */
    public static DexApplication loadSingle(Path dexPath, DiagnosticCollector diagnostics) {
        DexUnit unit = loadUnit(dexPath, dexPath.getFileName().toString(), diagnostics);
        return new DexApplication(dexPath, false, List.of(unit));
    }

    /**
     * 将内存中的 DexFile 包装为 DexUnit（常用于测试或内存回读复核）。
     *
     * @param dexFile     dexlib2 DexFile 对象
     * @param sourcePath  来源路径（可空）
     * @param entryName   单元名称
     * @param fileSize    字节大小
     * @param diagnostics 诊断收集器（可空）
     * @return DexUnit
     */
    public static DexUnit wrapDexFile(
            DexFile dexFile,
            Path sourcePath,
            String entryName,
            long fileSize,
            DiagnosticCollector diagnostics
    ) {
        Opcodes opcodes = dexFile.getOpcodes();
        int dexVersion = opcodes.artVersion >= 0 ? mapOpcodesToDexVersion(opcodes) : 35;
        int apiLevel = opcodes.api > 0 ? opcodes.api : 21;

        boolean hasInvokeCustom = false;
        boolean hasInvokePoly = false;
        boolean hasMethodHandles = false;

        List<DexClassInfo> classes = new ArrayList<>();
        for (ClassDef classDef : dexFile.getClasses()) {
            classes.add(new DexClassInfo(classDef));
            for (Method method : classDef.getMethods()) {
                MethodImplementation impl = method.getImplementation();
                if (impl == null) {
                    continue;
                }
                for (Instruction instr : impl.getInstructions()) {
                    Opcode op = instr.getOpcode();
                    if (op == Opcode.INVOKE_CUSTOM || op == Opcode.INVOKE_CUSTOM_RANGE) {
                        hasInvokeCustom = true;
                    } else if (op == Opcode.INVOKE_POLYMORPHIC || op == Opcode.INVOKE_POLYMORPHIC_RANGE) {
                        hasInvokePoly = true;
                    } else if (op == Opcode.CONST_METHOD_HANDLE || op == Opcode.CONST_METHOD_TYPE) {
                        hasMethodHandles = true;
                    }
                }
            }
        }

        if (hasInvokeCustom || hasInvokePoly || hasMethodHandles) {
            dexVersion = Math.max(dexVersion, 38);
            apiLevel = Math.max(apiLevel, 26);
            if (diagnostics != null) {
                diagnostics.warning(
                        "前端",
                        "HIGH_API_INSTRUCTION",
                        "检测到 DEX 038+ / API 26+ 高版本指令（invoke-custom / invoke-polymorphic / method-handle），将自动保留高版本 DEX 头，不执行非法降级",
                        entryName,
                        null
                );
            }
        }

        DexVersionInfo versionInfo = new DexVersionInfo(dexVersion, apiLevel, hasInvokeCustom, hasInvokePoly, hasMethodHandles);
        return new DexUnit(entryName, sourcePath, fileSize, versionInfo, opcodes, dexFile, classes);
    }

    private static int mapOpcodesToDexVersion(Opcodes opcodes) {
        if (opcodes.api >= 30) {
            return 40;
        }
        if (opcodes.api >= 28) {
            return 39;
        }
        if (opcodes.api >= 26) {
            return 38;
        }
        if (opcodes.api >= 24) {
            return 37;
        }
        return 35;
    }
}
