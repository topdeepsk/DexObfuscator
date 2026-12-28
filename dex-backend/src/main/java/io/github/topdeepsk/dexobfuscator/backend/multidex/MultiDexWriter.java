package io.github.topdeepsk.dexobfuscator.backend.multidex;

import com.android.tools.smali.dexlib2.DexFileFactory;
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
 * MultiDex 原子写出器，支持单 DEX 文件或 MultiDex 目录写出，并在提交前自动回读复核 DEX 结构合法性。
 */
public final class MultiDexWriter {

    /** 可选外部 DEX 深度验证钩子（由 dex-verifier 注入） */
    @FunctionalInterface
    public interface DexFilePreCommitValidator {
        void validateDexFile(Path tempDexFile) throws IOException;
    }

    private MultiDexWriter() {
    }

    /**
     * 将 MultiDexApplication 原子写出到目标路径。
     *
     * @param multiDexApp     分包结果
     * @param inputSourcePath 原始输入路径（用于防止原地覆写）
     * @param outputPath      输出路径（单分包且以 .dex 结尾则直接写单文件，否则作为输出目录写入 classes.dex/classes2.dex...）
     * @param validator       提交前外部验证钩子（可空）
     * @return 实际写出的 DEX 文件路径列表
     */
    public static List<Path> write(
            MultiDexApplication multiDexApp,
            Path inputSourcePath,
            Path outputPath,
            DexFilePreCommitValidator validator
    ) {
        AtomicFileWriter.ensureNotOverwritingInput(inputSourcePath, outputPath);
        List<Path> written = new ArrayList<>();
        List<DexPartition> partitions = multiDexApp.getPartitions();

        boolean writeAsSingleFile = partitions.size() == 1
                && !Files.isDirectory(outputPath)
                && outputPath.toString().toLowerCase().endsWith(".dex");

        if (writeAsSingleFile) {
            writePartition(partitions.get(0), multiDexApp.getOpcodes(), outputPath, validator);
            written.add(outputPath);
            return written;
        }

        Path outDir = outputPath.toString().toLowerCase().endsWith(".dex")
                ? outputPath.toAbsolutePath().normalize().getParent()
                : outputPath;
        if (outDir == null) {
            throw new DexObfuscatorException("BACK_OUT_DIR", "无法确定 MultiDex 输出目录：" + outputPath);
        }
        try {
            Files.createDirectories(outDir);
        } catch (IOException ex) {
            throw new DexObfuscatorException("BACK_OUT_DIR", "创建输出目录失败：" + outDir + "，原因：" + ex.getMessage(), ex);
        }
        for (DexPartition partition : partitions) {
            Path target = outDir.resolve(partition.getFileName());
            AtomicFileWriter.ensureNotOverwritingInput(inputSourcePath, target);
            writePartition(partition, multiDexApp.getOpcodes(), target, validator);
            written.add(target);
        }
        return written;
    }

    private static void writePartition(
            DexPartition partition,
            com.android.tools.smali.dexlib2.Opcodes opcodes,
            Path targetFile,
            DexFilePreCommitValidator validator
    ) {
        AtomicFileWriter.writeAtomically(
                targetFile,
                tempFile -> {
                    DexPool pool = new DexPool(opcodes);
                    for (ClassDef cls : partition.getClasses()) {
                        pool.internClass(cls);
                    }
                    pool.writeTo(new FileDataStore(tempFile.toFile()));
                },
                tempFile -> {
                    // 回读复核：确保写出的 DEX 可被 dexlib2 完整解析且类数量完全一致
                    var reloaded = DexFileFactory.loadDexFile(tempFile.toFile(), opcodes);
                    if (reloaded.getClasses().size() != partition.getClasses().size()) {
                        throw new DexObfuscatorException(
                                "BACK_READBACK_MISMATCH",
                                "写出回读复核失败：预期类数量 " + partition.getClasses().size()
                                        + "，实际读取 " + reloaded.getClasses().size()
                        );
                    }
                    if (validator != null) {
                        validator.validateDexFile(tempFile);
                    }
                }
        );
    }
}
