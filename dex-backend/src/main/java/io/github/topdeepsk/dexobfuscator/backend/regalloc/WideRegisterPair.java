package io.github.topdeepsk.dexobfuscator.backend.regalloc;

/**
 * 不可分割的 64 位宽寄存器配对模型 (low, low + 1)。
 */
public final class WideRegisterPair {

    private final int lowRegister;

    public WideRegisterPair(int lowRegister) {
        if (lowRegister < 0) {
            throw new IllegalArgumentException("宽寄存器低位编号不能为负：" + lowRegister);
        }
        this.lowRegister = lowRegister;
    }

    public int getLowRegister() {
        return lowRegister;
    }

    public int getHighRegister() {
        return lowRegister + 1;
    }
}
