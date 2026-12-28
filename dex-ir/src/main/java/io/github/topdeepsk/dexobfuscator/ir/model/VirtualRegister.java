package io.github.topdeepsk.dexobfuscator.ir.model;

/**
 * 虚拟寄存器描述符，记录逻辑编号、是否参数寄存器、是否宽寄存器及可选类型提示。
 */
public final class VirtualRegister {

    private final int id;
    private final boolean parameter;
    private final boolean wide;
    private final String typeHint;

    public VirtualRegister(int id, boolean parameter, boolean wide, String typeHint) {
        this.id = id;
        this.parameter = parameter;
        this.wide = wide;
        this.typeHint = typeHint;
    }

    public int getId() {
        return id;
    }

    public boolean isParameter() {
        return parameter;
    }

    public boolean isWide() {
        return wide;
    }

    public String getTypeHint() {
        return typeHint;
    }

    @Override
    public String toString() {
        return (parameter ? "p" : "v") + id + (wide ? ":wide" : "");
    }
}
