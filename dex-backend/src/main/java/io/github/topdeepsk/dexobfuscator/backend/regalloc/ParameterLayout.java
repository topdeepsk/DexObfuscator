package io.github.topdeepsk.dexobfuscator.backend.regalloc;

import java.util.Collections;
import java.util.List;

/**
 * 方法参数寄存器末尾对齐布局描述：严格保证参数位于 [totalRegisters - parameterCount, totalRegisters - 1]。
 */
public final class ParameterLayout {

    private final int totalRegisters;
    private final int parameterCount;
    private final int firstParameterRegister;
    private final List<Integer> physicalParameterRegisters;

    public ParameterLayout(int totalRegisters, int parameterCount, List<Integer> physicalParameterRegisters) {
        this.totalRegisters = totalRegisters;
        this.parameterCount = parameterCount;
        this.firstParameterRegister = Math.max(0, totalRegisters - parameterCount);
        this.physicalParameterRegisters = Collections.unmodifiableList(physicalParameterRegisters);
    }

    public int getTotalRegisters() {
        return totalRegisters;
    }

    public int getParameterCount() {
        return parameterCount;
    }

    public int getFirstParameterRegister() {
        return firstParameterRegister;
    }

    public List<Integer> getPhysicalParameterRegisters() {
        return physicalParameterRegisters;
    }

    /**
     * 校验参数是否严格满足 Dalvik 帧末尾对齐不变量。
     */
    public boolean isValidTailAligned() {
        if (totalRegisters < parameterCount) {
            return false;
        }
        if (physicalParameterRegisters.size() != parameterCount) {
            return false;
        }
        for (int i = 0; i < parameterCount; i++) {
            if (physicalParameterRegisters.get(i) != firstParameterRegister + i) {
                return false;
            }
        }
        return true;
    }
}
