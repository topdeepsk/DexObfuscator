package io.github.topdeepsk.dexobfuscator.frontend;

import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import io.github.topdeepsk.dexobfuscator.core.exception.DexObfuscatorException;
import io.github.topdeepsk.dexobfuscator.core.util.AtomicFileWriter;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * 无变换原样往返写出器（Identity Round-Trip），使用 dexlib2 DexPool 直接回写并通过临时文件原子替换。
 */
public final class DexRoundTripWriter {

    private DexRoundTripWriter() {
    }

    /**
     * 将单个或 MultiDex 应用原样写出到目标文件或目录。
     *
     * @param application 应用视图
     * @param outputPath  输出文件路径（单 DEX）或输出目录（MultiDex）
     * @param minSdk      目标最低 SDK
     * @return 实际写出的 DEX 文件路径列表
     */
    public static List<Path> writeIdentity(DexApplication application, Path outputPath, int minSdk) {
        AtomicFileWriter.ensureNotOverwritingInput(application.getSourcePath(), outputPath);
        List<Path> written = new ArrayList<>();
        if (application.getUnits().size() == 1 && !Files.isDirectory(outputPath) && outputPath.toString().toLowerCase().endsWith(".dex")) {
            DexUnit unit = application.getUnits().get(0);
            writeSingleUnit(unit, outputPath, unit.getVersionInfo().toOpcodes(minSdk));
            written.add(outputPath);
            return written;
        }

        try {
            Files.createDirectories(outputPath);
        } catch (IOException ex) {
            throw new DexObfuscatorException("FRONT_OUT_DIR", "创建输出目录失败：" + outputPath + "，原因：" + ex.getMessage(), ex);
        }
        for (DexUnit unit : application.getUnits()) {
            Path target = outputPath.resolve(unit.getEntryName());
            AtomicFileWriter.ensureNotOverwritingInput(unit.getSourcePath(), target);
            writeSingleUnit(unit, target, unit.getVersionInfo().toOpcodes(minSdk));
            written.add(target);
        }
        return written;
    }

    /**
     * 将单个 DexUnit 原样写入目标路径。
     *
     * @param unit       DEX 单元
     * @param targetFile 目标文件
     * @param opcodes    目标 Opcodes
     */
    public static void writeSingleUnit(DexUnit unit, Path targetFile, Opcodes opcodes) {
        AtomicFileWriter.writeAtomically(targetFile, tempFile -> {
            DexPool dexPool = new DexPool(opcodes);
            for (DexClassInfo cls : unit.getClasses()) {
                ClassDef classDef = cls.getRawClassDef();
                dexPool.internClass(classDef);
            }
            dexPool.writeTo(new FileDataStore(tempFile.toFile()));
        }, null);
    }
}
