package io.github.topdeepsk.dexobfuscator.ir.expr;

import java.util.Objects;

/**
 * 常量表达式节点。
 */
public final class ConstantExpression implements Expression {

    private final ValueType valueType;
    private final Number value;

    public ConstantExpression(ValueType valueType, Number value) {
        this.valueType = Objects.requireNonNull(valueType, "常量值类型不能为空");
        this.value = Objects.requireNonNull(value, "常量值不能为空");
    }

    public static ConstantExpression ofInt(int v) {
        return new ConstantExpression(ValueType.INT, v);
    }

    public static ConstantExpression ofLong(long v) {
        return new ConstantExpression(ValueType.LONG, v);
    }

    public static ConstantExpression ofFloat(float v) {
        return new ConstantExpression(ValueType.FLOAT, v);
    }

    public static ConstantExpression ofDouble(double v) {
        return new ConstantExpression(ValueType.DOUBLE, v);
    }

    @Override
    public ValueType getValueType() {
        return valueType;
    }

    public Number getValue() {
        return value;
    }

    @Override
    public String toReadableString() {
        return switch (valueType) {
            case LONG -> value.longValue() + "L";
            case FLOAT -> value.floatValue() + "f";
            case DOUBLE -> value.doubleValue() + "d";
            case INT -> Integer.toString(value.intValue());
        };
    }
}
