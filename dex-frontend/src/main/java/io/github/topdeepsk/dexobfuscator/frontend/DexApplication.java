package io.github.topdeepsk.dexobfuscator.frontend;

import com.android.tools.smali.dexlib2.Opcodes;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 应用程序级只读 DEX 视图，统一聚合单 DEX 或 MultiDex 目录中的全部类与元信息。
 */
public final class DexApplication {

    private final Path sourcePath;
    private final boolean multiDex;
    private final List<DexUnit> units;
    private final List<DexClassInfo> allClasses;
    private final Map<String, DexClassInfo> classIndex;
    private final List<String> duplicateSkippedClasses;
    private final DexVersionInfo mergedVersionInfo;

    public DexApplication(Path sourcePath, boolean multiDex, List<DexUnit> units) {
        this.sourcePath = sourcePath;
        this.multiDex = multiDex;
        this.units = Collections.unmodifiableList(new ArrayList<>(units));

        List<DexClassInfo> classes = new ArrayList<>();
        Map<String, DexClassInfo> map = new LinkedHashMap<>();
        List<String> duplicates = new ArrayList<>();
        int maxDexVersion = 35;
        int maxApi = 21;
        boolean hasInvokeCustom = false;
        boolean hasInvokePoly = false;
        boolean hasMethodHandles = false;

        for (DexUnit unit : units) {
            DexVersionInfo vi = unit.getVersionInfo();
            maxDexVersion = Math.max(maxDexVersion, vi.getDexVersion());
            maxApi = Math.max(maxApi, vi.getApiLevel());
            hasInvokeCustom |= vi.hasInvokeCustom();
            hasInvokePoly |= vi.hasInvokePolymorphic();
            hasMethodHandles |= vi.hasMethodHandles();
            for (DexClassInfo cls : unit.getClasses()) {
                // 严格遵循 Android MultiDex 按 classes.dex -> classes2.dex... 顺序加载规则：同名类仅首次加载生效，后加载者跳过
                if (map.putIfAbsent(cls.getType(), cls) == null) {
                    classes.add(cls);
                } else {
                    duplicates.add(cls.getType() + "（来自 " + unit.getEntryName() + "）");
                }
            }
        }

        this.allClasses = Collections.unmodifiableList(classes);
        this.classIndex = Collections.unmodifiableMap(map);
        this.duplicateSkippedClasses = Collections.unmodifiableList(duplicates);
        this.mergedVersionInfo = new DexVersionInfo(maxDexVersion, maxApi, hasInvokeCustom, hasInvokePoly, hasMethodHandles);
    }

    public Path getSourcePath() {
        return sourcePath;
    }

    public boolean isMultiDex() {
        return multiDex;
    }

    public List<DexUnit> getUnits() {
        return units;
    }

    public List<DexClassInfo> getAllClasses() {
        return allClasses;
    }

    public List<String> getDuplicateSkippedClasses() {
        return duplicateSkippedClasses;
    }

    public DexClassInfo findClass(String typeDescriptor) {
        return classIndex.get(typeDescriptor);
    }

    public DexVersionInfo getMergedVersionInfo() {
        return mergedVersionInfo;
    }

    public Opcodes resolveOpcodes(int configuredMinSdk) {
        return mergedVersionInfo.toOpcodes(configuredMinSdk);
    }

    public int getTotalClassCount() {
        return allClasses.size();
    }

    public int getTotalMethodCount() {
        int total = 0;
        for (DexClassInfo cls : allClasses) {
            total += cls.getAllMethods().size();
        }
        return total;
    }

    public int getTotalFieldCount() {
        int total = 0;
        for (DexClassInfo cls : allClasses) {
            total += cls.getFields().size();
        }
        return total;
    }

    public int getTotalInstructionCount() {
        int total = 0;
        for (DexClassInfo cls : allClasses) {
            for (DexMethodInfo method : cls.getAllMethods()) {
                total += method.getInstructionCount();
            }
        }
        return total;
    }

    public long getTotalSizeBytes() {
        long total = 0;
        for (DexUnit unit : units) {
            total += unit.getFileSizeBytes();
        }
        return total;
    }
}
