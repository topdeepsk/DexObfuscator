package io.github.topdeepsk.dexobfuscator.ir.expr;

import java.util.Objects;

/**
 * 一元运算表达式节点（取负、按位取反）。
 */
public final class UnaryExpression implements Expression {

    public enum Operator {
        NEG("-"),
        NOT("~");

        private final String symbol;

        Operator(String symbol) {
            this.symbol = symbol;
        }

        public String getSymbol() {
            return symbol;
        }
    }

    private final Operator operator;
    private final Expression operand;

    public UnaryExpression(Operator operator, Expression operand) {
        this.operator = Objects.requireNonNull(operator, "一元运算符不能为空");
        this.operand = Objects.requireNonNull(operand, "操作数不能为空");
    }

    public Operator getOperator() {
        return operator;
    }

    public Expression getOperand() {
        return operand;
    }

    @Override
    public ValueType getValueType() {
        return operand.getValueType();
    }

    @Override
    public String toReadableString() {
        return "(" + operator.getSymbol() + operand.toReadableString() + ")";
    }
}
