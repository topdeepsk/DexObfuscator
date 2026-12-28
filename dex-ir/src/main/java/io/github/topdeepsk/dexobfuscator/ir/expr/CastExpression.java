package io.github.topdeepsk.dexobfuscator.ir.expr;

import java.util.Objects;

/**
 * 数值类型转换表达式节点（如 int-to-long、int-to-byte、double-to-int 等）。
 */
public final class CastExpression implements Expression {

    public enum CastKind {
        INT_TO_LONG(ValueType.LONG),
        INT_TO_FLOAT(ValueType.FLOAT),
        INT_TO_DOUBLE(ValueType.DOUBLE),
        LONG_TO_INT(ValueType.INT),
        LONG_TO_FLOAT(ValueType.FLOAT),
        LONG_TO_DOUBLE(ValueType.DOUBLE),
        FLOAT_TO_INT(ValueType.INT),
        FLOAT_TO_LONG(ValueType.LONG),
        FLOAT_TO_DOUBLE(ValueType.DOUBLE),
        DOUBLE_TO_INT(ValueType.INT),
        DOUBLE_TO_LONG(ValueType.LONG),
        DOUBLE_TO_FLOAT(ValueType.FLOAT),
        INT_TO_BYTE(ValueType.INT),
        INT_TO_CHAR(ValueType.INT),
        INT_TO_SHORT(ValueType.INT);

        private final ValueType targetType;

        CastKind(ValueType targetType) {
            this.targetType = targetType;
        }

        public ValueType getTargetType() {
            return targetType;
        }
    }

    private final CastKind castKind;
    private final Expression operand;

    public CastExpression(CastKind castKind, Expression operand) {
        this.castKind = Objects.requireNonNull(castKind, "转换类型不能为空");
        this.operand = Objects.requireNonNull(operand, "转换操作数不能为空");
    }

    public CastKind getCastKind() {
        return castKind;
    }

    public Expression getOperand() {
        return operand;
    }

    @Override
    public ValueType getValueType() {
        return castKind.getTargetType();
    }

    @Override
    public String toReadableString() {
        return "(" + castKind.name().toLowerCase() + "(" + operand.toReadableString() + "))";
    }
}
