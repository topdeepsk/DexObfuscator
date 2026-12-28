package io.github.topdeepsk.dexobfuscator.backend.multidex;

import com.android.tools.smali.dexlib2.Opcodes;

import java.util.Collections;
import java.util.List;

/**
 * 分包完成后的 MultiDex 应用输出视图。
 */
public final class MultiDexApplication {

    private final Opcodes opcodes;
    private final List<DexPartition> partitions;

    public MultiDexApplication(Opcodes opcodes, List<DexPartition> partitions) {
        this.opcodes = opcodes;
        this.partitions = Collections.unmodifiableList(partitions);
    }

    public Opcodes getOpcodes() {
        return opcodes;
    }

    public List<DexPartition> getPartitions() {
        return partitions;
    }

    public boolean isMultiDex() {
        return partitions.size() > 1;
    }

    public int getTotalClassCount() {
        int sum = 0;
        for (DexPartition p : partitions) {
            sum += p.getClasses().size();
        }
        return sum;
    }
}
