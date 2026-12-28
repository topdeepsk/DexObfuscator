package io.github.topdeepsk.dexobfuscator.backend.multidex;

import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.exception.DexObfuscatorException;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * MultiDex 自动分包器：实时追踪 method_ids、field_ids、type_ids、string_ids 四项 65535 容量上限，
 * 优先保证主 DEX 必需类留在 classes.dex，超限时自动拆分至 classes2.dex、classes3.dex...，绝不丢弃任何类。
 */
public final class MultiDexSplitter {

    private MultiDexSplitter() {
    }

    /**
     * 将 ClassDef 集合按容量限制切分为一个或多个 DexPartition。
     *
     * @param classes        待写出的全部 ClassDef
     * @param opcodes        目标 Opcodes
     * @param multiDexConfig MultiDex 配置
     * @return MultiDexApplication 分包结果
     */
    public static MultiDexApplication split(
            List<ClassDef> classes,
            Opcodes opcodes,
            ObfuscationConfig.MultiDexConfig multiDexConfig
    ) {
        int maxMethods = multiDexConfig.getMaxMethodIds();
        int maxFields = multiDexConfig.getMaxFieldIds();
        int maxTypes = multiDexConfig.getMaxTypeIds();
        int maxStrings = multiDexConfig.getMaxStringIds();

        Set<String> mainKeep = new LinkedHashSet<>();
        for (String name : multiDexConfig.getMainDexKeepClasses()) {
            mainKeep.add(name.startsWith("L") ? name : DexTypeUtils.javaNameToDescriptor(name));
        }

        // 将主 DEX 保留类排在前面，其余类按原顺序紧随其后
        List<ClassDef> ordered = new ArrayList<>(classes.size());
        for (ClassDef c : classes) {
            if (mainKeep.contains(c.getType())) {
                ordered.add(c);
            }
        }
        for (ClassDef c : classes) {
            if (!mainKeep.contains(c.getType())) {
                ordered.add(c);
            }
        }

        List<DexPartition> partitions = new ArrayList<>();
        DexPartition current = new DexPartition(1);
        partitions.add(current);

        for (ClassDef cls : ordered) {
            DexReferenceCounter.ReferenceFootprint fp = DexReferenceCounter.measureClass(cls);
            if (!current.getClasses().isEmpty()
                    && current.getFootprint().wouldExceed(fp, maxMethods, maxFields, maxTypes, maxStrings)) {
                if (!multiDexConfig.isEnabled()) {
                    throw new DexObfuscatorException(
                            "BACK_DEX_LIMIT_EXCEEDED",
                            "单 DEX 容量超过限制且未开启 MultiDex 自动分包，当前触发类：" + cls.getType()
                    );
                }
                current = new DexPartition(partitions.size() + 1);
                partitions.add(current);
            }
            current.addClass(cls, fp);
        }

        return new MultiDexApplication(opcodes, partitions);
    }
}
