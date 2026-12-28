package io.github.topdeepsk.dexobfuscator.ir.expr;

/**
 * 高级表达式树顶层接口，用于建模算术、位运算、常量与比较语义，支撑 MBA、仿射编码与差分验证。
 */
public interface Expression {

    /** 表达式值类型 */
    enum ValueType {
        INT,
        LONG,
        FLOAT,
        DOUBLE
    }

    /**
     * 获取该表达式的求值类型。
     *
     * @return 值类型
     */
    ValueType getValueType();

    /**
     * 转为可读中缀表达式文本。
     *
     * @return 表达式文本
     */
    String toReadableString();
}
