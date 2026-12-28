package io.github.topdeepsk.dexobfuscator.ir.model;

/**
 * 物理寄存器槽位模型，表示最终映射至 Dalvik 寄存器帧 [0, registerCount - 1] 的物理编号。
 */
public final class PhysicalRegister {

    private final int index;
    private final boolean wide;

    public PhysicalRegister(int index, boolean wide) {
        if (index < 0) {
            throw new IllegalArgumentException("物理寄存器编号不能为负数：" + index);
        }
        this.index = index;
        this.wide = wide;
    }

    public int getIndex() {
        return index;
    }

    public boolean isWide() {
        return wide;
    }

    public int getHighIndex() {
        return wide ? index + 1 : index;
    }

    @Override
    public String toString() {
        return wide ? ("v" + index + "..v" + (index + 1)) : ("v" + index);
    }
}
