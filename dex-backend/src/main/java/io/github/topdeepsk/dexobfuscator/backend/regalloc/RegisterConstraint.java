package io.github.topdeepsk.dexobfuscator.backend.regalloc;

/**
 * 寄存器编码约束模型（4-bit / 8-bit / 16-bit 位宽与连续范围约束）。
 */
public final class RegisterConstraint {

    public static final int MAX_4BIT = 15;
    public static final int MAX_8BIT = 255;
    public static final int MAX_16BIT = 65535;

    private final int maxRegisterIndex;
    private final boolean requiresContiguousRange;
    private final boolean wide;

    public RegisterConstraint(int maxRegisterIndex, boolean requiresContiguousRange, boolean wide) {
        this.maxRegisterIndex = maxRegisterIndex;
        this.requiresContiguousRange = requiresContiguousRange;
        this.wide = wide;
    }

    public int getMaxRegisterIndex() {
        return maxRegisterIndex;
    }

    public boolean isRequiresContiguousRange() {
        return requiresContiguousRange;
    }

    public boolean isWide() {
        return wide;
    }

    public boolean isSatisfiedBy(int register) {
        return register >= 0 && register <= maxRegisterIndex;
    }
}
