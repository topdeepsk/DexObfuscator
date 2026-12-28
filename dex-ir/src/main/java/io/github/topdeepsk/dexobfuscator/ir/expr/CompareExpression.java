package io.github.topdeepsk.dexobfuscator.ir.expr;

import java.util.Objects;

/**
 * 比较表达式节点（对应 Dalvik cmp-long、cmpl-float、cmpg-float、cmpl-double、cmpg-double）。
 */
public final class CompareExpression implements Expression {

    public enum CompareKind {
        CMP_LONG,
        CMPL_FLOAT,
        CMPG_FLOAT,
        CMPL_DOUBLE,
        CMPG_DOUBLE
    }

    private final CompareKind compareKind;
    private final Expression left;
    private final Expression right;

    public CompareExpression(CompareKind compareKind, Expression left, Expression right) {
        this.compareKind = Objects.requireNonNull(compareKind, "比较类型不能为空");
        this.left = Objects.requireNonNull(left, "左操作数不能为空");
        this.right = Objects.requireNonNull(right, "右操作数不能为空");
    }

    public CompareKind getCompareKind() {
        return compareKind;
    }

    public Expression getLeft() {
        return left;
    }

    public Expression getRight() {
        return right;
    }

    @Override
    public ValueType getValueType() {
        return ValueType.INT;
    }

    @Override
    public String toReadableString() {
        return compareKind.name().toLowerCase() + "(" + left.toReadableString() + ", " + right.toReadableString() + ")";
    }
}
