package io.github.topdeepsk.dexobfuscator.core.util;

import io.github.topdeepsk.dexobfuscator.core.exception.DexObfuscatorException;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Objects;

/**
 * 原子文件写出工具：先写入目标同目录的临时文件，可选执行校验回调，全部通过后再原子替换目标路径。
 * 严格禁止输出路径与原始输入路径指向同一文件，确保原始 DEX 绝对只读。
 */
public final class AtomicFileWriter {

    /**
     * 临时文件写入回调接口。
     */
    @FunctionalInterface
    public interface FileContentWriter {
        void writeTo(Path tempFile) throws IOException;
    }

    /**
     * 临时文件提交前校验回调接口。
     */
    @FunctionalInterface
    public interface PreCommitValidator {
        void validate(Path tempFile) throws IOException;
    }

    private AtomicFileWriter() {
    }

    /**
     * 校验输出路径不覆盖任何输入文件。
     *
     * @param inputPath  原始输入路径（可空）
     * @param outputPath 目标输出路径
     */
    public static void ensureNotOverwritingInput(Path inputPath, Path outputPath) {
        Objects.requireNonNull(outputPath, "输出路径不能为空");
        if (inputPath == null) {
            return;
        }
        Path normIn = inputPath.toAbsolutePath().normalize();
        Path normOut = outputPath.toAbsolutePath().normalize();
        if (normIn.equals(normOut)) {
            throw new DexObfuscatorException(
                    "IO_READONLY_INPUT",
                    "禁止覆盖原始输入路径，请指定不同的输出路径：" + normOut
            );
        }
    }

    /**
     * 使用临时文件写入并在可选校验通过后原子替换目标文件。
     *
     * @param targetFile 目标输出文件
     * @param writer     写入回调
     * @param validator  提交前校验回调（可空）
     */
    public static void writeAtomically(Path targetFile, FileContentWriter writer, PreCommitValidator validator) {
        Objects.requireNonNull(targetFile, "目标文件路径不能为空");
        Objects.requireNonNull(writer, "文件写入回调不能为空");

        Path normalizedTarget = targetFile.toAbsolutePath().normalize();
        Path parentDir = normalizedTarget.getParent();
        if (parentDir == null) {
            throw new DexObfuscatorException("IO_PARENT_MISSING", "无法解析目标文件父目录：" + normalizedTarget);
        }

        Path tempFile = null;
        try {
            Files.createDirectories(parentDir);
            tempFile = Files.createTempFile(parentDir, "." + normalizedTarget.getFileName() + ".", ".tmp");
            writer.writeTo(tempFile);
            if (validator != null) {
                validator.validate(tempFile);
            }
            try {
                Files.move(tempFile, normalizedTarget, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tempFile, normalizedTarget, StandardCopyOption.REPLACE_EXISTING);
            }
            tempFile = null;
        } catch (DexObfuscatorException ex) {
            throw ex;
        } catch (IOException ex) {
            throw new DexObfuscatorException("IO_ATOMIC_WRITE", "原子写出文件失败：" + normalizedTarget + "，原因：" + ex.getMessage(), ex);
        } finally {
            if (tempFile != null) {
                try {
                    Files.deleteIfExists(tempFile);
                } catch (IOException ignored) {
                    // 清理临时文件失败不影响已抛出的主异常
                }
            }
        }
    }
}
