package io.github.topdeepsk.dexobfuscator.frontend;

import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.DexFile;

import java.nio.file.Path;
import java.util.Collections;
import java.util.List;

/**
 * 单个 DEX 文件单元（如 classes.dex 或 classes2.dex）。
 */
public final class DexUnit {

    private final String entryName;
    private final Path sourcePath;
    private final long fileSizeBytes;
    private final DexVersionInfo versionInfo;
    private final Opcodes opcodes;
    private final DexFile rawDexFile;
    private final List<DexClassInfo> classes;

    public DexUnit(
            String entryName,
            Path sourcePath,
            long fileSizeBytes,
            DexVersionInfo versionInfo,
            Opcodes opcodes,
            DexFile rawDexFile,
            List<DexClassInfo> classes
    ) {
        this.entryName = entryName;
        this.sourcePath = sourcePath;
        this.fileSizeBytes = fileSizeBytes;
        this.versionInfo = versionInfo;
        this.opcodes = opcodes;
        this.rawDexFile = rawDexFile;
        this.classes = Collections.unmodifiableList(classes);
    }

    public String getEntryName() {
        return entryName;
    }

    public Path getSourcePath() {
        return sourcePath;
    }

    public long getFileSizeBytes() {
        return fileSizeBytes;
    }

    public DexVersionInfo getVersionInfo() {
        return versionInfo;
    }

    public Opcodes getOpcodes() {
        return opcodes;
    }

    public DexFile getRawDexFile() {
        return rawDexFile;
    }

    public List<DexClassInfo> getClasses() {
        return classes;
    }
}
