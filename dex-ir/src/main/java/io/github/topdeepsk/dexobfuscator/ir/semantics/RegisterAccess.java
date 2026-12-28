package io.github.topdeepsk.dexobfuscator.ir.semantics;

/**
 * 指令对单个寄存器槽位的读写访问描述。
 */
public final class RegisterAccess {

    /** 访问方向 */
    public enum AccessKind {
        READ,
        WRITE
    }

    /** Dalvik 值类别提示（用于辅助类型推理与零值/空引用区分） */
    public enum ValueCategory {
        INT_OR_FLOAT,
        WIDE,
        REFERENCE,
        ZERO_OR_NULL,
        UNKNOWN
    }

    private final int register;
    private final AccessKind kind;
    private final boolean wide;
    private final ValueCategory category;

    public RegisterAccess(int register, AccessKind kind, boolean wide, ValueCategory category) {
        this.register = register;
        this.kind = kind;
        this.wide = wide;
        this.category = category;
    }

    public int getRegister() {
        return register;
    }

    public AccessKind getKind() {
        return kind;
    }

    public boolean isRead() {
        return kind == AccessKind.READ;
    }

    public boolean isWrite() {
        return kind == AccessKind.WRITE;
    }

    public boolean isWide() {
        return wide;
    }

    public ValueCategory getCategory() {
        return category;
    }

    @Override
    public String toString() {
        return (isWrite() ? "DEF" : "USE") + "(v" + register + (wide ? ":wide" : "") + "," + category + ")";
    }
}
