package io.github.topdeepsk.dexobfuscator.ir.expr;

import java.util.Objects;

/**
 * 变量引用表达式节点（对应虚拟寄存器或符号变量）。
 */
public final class VariableExpression implements Expression {

    private final String name;
    private final ValueType valueType;

    public VariableExpression(String name, ValueType valueType) {
        this.name = Objects.requireNonNull(name, "变量名不能为空");
        this.valueType = Objects.requireNonNull(valueType, "变量值类型不能为空");
    }

    public String getName() {
        return name;
    }

    @Override
    public ValueType getValueType() {
        return valueType;
    }

    @Override
    public String toReadableString() {
        return name;
    }
}
