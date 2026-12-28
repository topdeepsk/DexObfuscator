package io.github.topdeepsk.dexobfuscator.analysis.type;

import java.util.Arrays;

/**
 * 某一程序点处全部虚拟寄存器槽位的类型环境快照，支持值相等判断与不可变风格合并。
 */
public final class TypeEnvironment {

    private final TypeState[] registers;

    public TypeEnvironment(int registerCount) {
        this.registers = new TypeState[Math.max(0, registerCount)];
        Arrays.fill(this.registers, TypeState.UNKNOWN);
    }

    private TypeEnvironment(TypeState[] registers) {
        this.registers = registers;
    }

    public int size() {
        return registers.length;
    }

    public TypeState get(int register) {
        if (register < 0 || register >= registers.length) {
            return TypeState.UNKNOWN;
        }
        return registers[register];
    }

    public void set(int register, TypeState state) {
        if (register >= 0 && register < registers.length) {
            registers[register] = state == null ? TypeState.UNKNOWN : state;
        }
    }

    /**
     * 设置宽寄存器低位与高位连续配对（如 LONG + LONG_HI 或 DOUBLE + DOUBLE_HI）。
     */
    public void setWide(int lowRegister, TypeState lowState) {
        set(lowRegister, lowState);
        if (lowState.getKind() == TypeState.Kind.LONG) {
            set(lowRegister + 1, TypeState.LONG_HI);
        } else if (lowState.getKind() == TypeState.Kind.DOUBLE) {
            set(lowRegister + 1, TypeState.DOUBLE_HI);
        } else {
            set(lowRegister + 1, TypeState.UNKNOWN);
        }
    }

    public TypeEnvironment copy() {
        return new TypeEnvironment(Arrays.copyOf(registers, registers.length));
    }

    /**
     * 与另一类型环境逐槽位合并，返回新的 TypeEnvironment。
     */
    public TypeEnvironment merge(TypeEnvironment other, TypeMerger merger) {
        int len = Math.max(this.registers.length, other.registers.length);
        TypeState[] merged = new TypeState[len];
        for (int i = 0; i < len; i++) {
            merged[i] = merger.merge(this.get(i), other.get(i));
        }
        return new TypeEnvironment(merged);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof TypeEnvironment other)) return false;
        return Arrays.equals(registers, other.registers);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(registers);
    }
}
