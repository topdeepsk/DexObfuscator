package io.github.topdeepsk.dexobfuscator.ir.expr;

import io.github.topdeepsk.dexobfuscator.core.exception.DexObfuscatorException;

import java.util.Map;

/**
 * 高级表达式求值器，严格依照 Dalvik 数值语义执行求值。
 */
public final class ExpressionEvaluator {

    private ExpressionEvaluator() {
    }

    /**
     * 在给定变量环境下对表达式求值。
     *
     * @param expression 目标表达式
     * @param env        变量名到数值的映射
     * @return 求值结果（Integer / Long / Float / Double）
     */
    public static Number evaluate(Expression expression, Map<String, Number> env) {
        if (expression instanceof ConstantExpression c) {
            return c.getValue();
        }
        if (expression instanceof VariableExpression v) {
            Number val = env.get(v.getName());
            if (val == null) {
                throw new DexObfuscatorException("IR_EVAL_VAR", "表达式求值缺少变量绑定：" + v.getName());
            }
            return val;
        }
        if (expression instanceof UnaryExpression u) {
            Number val = evaluate(u.getOperand(), env);
            return switch (u.getValueType()) {
                case INT -> u.getOperator() == UnaryExpression.Operator.NEG ? -val.intValue() : ~val.intValue();
                case LONG -> u.getOperator() == UnaryExpression.Operator.NEG ? -val.longValue() : ~val.longValue();
                case FLOAT -> -val.floatValue();
                case DOUBLE -> -val.doubleValue();
            };
        }
        if (expression instanceof BinaryExpression b) {
            Number lv = evaluate(b.getLeft(), env);
            Number rv = evaluate(b.getRight(), env);
            return switch (b.getValueType()) {
                case INT -> evalIntBinary(b.getOperator(), lv.intValue(), rv.intValue());
                case LONG -> evalLongBinary(b.getOperator(), lv.longValue(), rv);
                case FLOAT -> evalFloatBinary(b.getOperator(), lv.floatValue(), rv.floatValue());
                case DOUBLE -> evalDoubleBinary(b.getOperator(), lv.doubleValue(), rv.doubleValue());
            };
        }
        if (expression instanceof CastExpression cast) {
            Number val = evaluate(cast.getOperand(), env);
            return switch (cast.getCastKind()) {
                case INT_TO_LONG -> (long) val.intValue();
                case INT_TO_FLOAT -> (float) val.intValue();
                case INT_TO_DOUBLE -> (double) val.intValue();
                case LONG_TO_INT -> (int) val.longValue();
                case LONG_TO_FLOAT -> (float) val.longValue();
                case LONG_TO_DOUBLE -> (double) val.longValue();
                case FLOAT_TO_INT -> (int) val.floatValue();
                case FLOAT_TO_LONG -> (long) val.floatValue();
                case FLOAT_TO_DOUBLE -> (double) val.floatValue();
                case DOUBLE_TO_INT -> (int) val.doubleValue();
                case DOUBLE_TO_LONG -> (long) val.doubleValue();
                case DOUBLE_TO_FLOAT -> (float) val.doubleValue();
                case INT_TO_BYTE -> (int) ((byte) val.intValue());
                case INT_TO_CHAR -> (int) ((char) val.intValue());
                case INT_TO_SHORT -> (int) ((short) val.intValue());
            };
        }
        if (expression instanceof CompareExpression cmp) {
            Number lv = evaluate(cmp.getLeft(), env);
            Number rv = evaluate(cmp.getRight(), env);
            return switch (cmp.getCompareKind()) {
                case CMP_LONG -> Long.compare(lv.longValue(), rv.longValue());
                case CMPL_FLOAT -> ArithmeticSemantics.cmplFloat(lv.floatValue(), rv.floatValue());
                case CMPG_FLOAT -> ArithmeticSemantics.cmpgFloat(lv.floatValue(), rv.floatValue());
                case CMPL_DOUBLE -> ArithmeticSemantics.cmplDouble(lv.doubleValue(), rv.doubleValue());
                case CMPG_DOUBLE -> ArithmeticSemantics.cmpgDouble(lv.doubleValue(), rv.doubleValue());
            };
        }
        throw new DexObfuscatorException("IR_EVAL_UNSUPPORTED", "不支持的表达式节点类型：" + expression.getClass().getName());
    }

    private static int evalIntBinary(BinaryExpression.Operator op, int l, int r) {
        return switch (op) {
            case ADD -> ArithmeticSemantics.addInt(l, r);
            case SUB -> ArithmeticSemantics.subInt(l, r);
            case MUL -> ArithmeticSemantics.mulInt(l, r);
            case DIV -> ArithmeticSemantics.divInt(l, r);
            case REM -> ArithmeticSemantics.remInt(l, r);
            case AND -> l & r;
            case OR -> l | r;
            case XOR -> l ^ r;
            case SHL -> ArithmeticSemantics.shlInt(l, r);
            case SHR -> ArithmeticSemantics.shrInt(l, r);
            case USHR -> ArithmeticSemantics.ushrInt(l, r);
        };
    }

    private static long evalLongBinary(BinaryExpression.Operator op, long l, Number r) {
        return switch (op) {
            case ADD -> ArithmeticSemantics.addLong(l, r.longValue());
            case SUB -> ArithmeticSemantics.subLong(l, r.longValue());
            case MUL -> ArithmeticSemantics.mulLong(l, r.longValue());
            case DIV -> ArithmeticSemantics.divLong(l, r.longValue());
            case REM -> ArithmeticSemantics.remLong(l, r.longValue());
            case AND -> l & r.longValue();
            case OR -> l | r.longValue();
            case XOR -> l ^ r.longValue();
            case SHL -> ArithmeticSemantics.shlLong(l, r.intValue());
            case SHR -> ArithmeticSemantics.shrLong(l, r.intValue());
            case USHR -> ArithmeticSemantics.ushrLong(l, r.intValue());
        };
    }

    private static float evalFloatBinary(BinaryExpression.Operator op, float l, float r) {
        return switch (op) {
            case ADD -> l + r;
            case SUB -> l - r;
            case MUL -> l * r;
            case DIV -> l / r;
            case REM -> l % r;
            default -> throw new DexObfuscatorException("IR_EVAL_FLOAT", "浮点类型不支持位运算符：" + op);
        };
    }

    private static double evalDoubleBinary(BinaryExpression.Operator op, double l, double r) {
        return switch (op) {
            case ADD -> l + r;
            case SUB -> l - r;
            case MUL -> l * r;
            case DIV -> l / r;
            case REM -> l % r;
            default -> throw new DexObfuscatorException("IR_EVAL_DOUBLE", "双精度浮点类型不支持位运算符：" + op);
        };
    }
}
