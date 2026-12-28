package io.github.topdeepsk.dexobfuscator.ir.expr;

import java.util.Objects;

/**
 * 二元算术/位运算表达式节点。
 */
public final class BinaryExpression implements Expression {

    public enum Operator {
        ADD("+"),
        SUB("-"),
        MUL("*"),
        DIV("/"),
        REM("%"),
        AND("&"),
        OR("|"),
        XOR("^"),
        SHL("<<"),
        SHR(">>"),
        USHR(">>>");

        private final String symbol;

        Operator(String symbol) {
            this.symbol = symbol;
        }

        public String getSymbol() {
            return symbol;
        }
    }

    private final Operator operator;
    private final Expression left;
    private final Expression right;
    private final ValueType valueType;

    public BinaryExpression(Operator operator, Expression left, Expression right, ValueType valueType) {
        this.operator = Objects.requireNonNull(operator, "二元运算符不能为空");
        this.left = Objects.requireNonNull(left, "左操作数不能为空");
        this.right = Objects.requireNonNull(right, "右操作数不能为空");
        this.valueType = Objects.requireNonNull(valueType, "结果值类型不能为空");
    }

    public Operator getOperator() {
        return operator;
    }

    public Expression getLeft() {
        return left;
    }

    public Expression getRight() {
        return right;
    }

    @Override
    public ValueType getValueType() {
        return valueType;
    }

    @Override
    public String toReadableString() {
        return "(" + left.toReadableString() + " " + operator.getSymbol() + " " + right.toReadableString() + ")";
    }
}
