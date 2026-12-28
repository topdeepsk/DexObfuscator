package io.github.topdeepsk.dexobfuscator.ir.expr;

import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 表达式语义等价性差分校验器，覆盖极值边界（0、1、-1、MIN_VALUE、MAX_VALUE）与确定性随机向量。
 */
public final class ExpressionEquivalenceChecker {

    private static final int[] INT_BOUNDARIES = {
            0, 1, -1, 2, -2, 7, -7, 127, -128, 32767, -32768,
            Integer.MAX_VALUE, Integer.MIN_VALUE, 0x55555555, 0xAAAAAAAA
    };

    private static final long[] LONG_BOUNDARIES = {
            0L, 1L, -1L, 2L, -2L, 31L, 63L,
            Integer.MAX_VALUE, Integer.MIN_VALUE,
            Long.MAX_VALUE, Long.MIN_VALUE,
            0x5555555555555555L, 0xAAAAAAAAAAAAAAAAL
    };

    private ExpressionEquivalenceChecker() {
    }

    /**
     * 对两个具有相同变量集合的整型或长整型表达式执行边界 + 随机差分等价校验。
     *
     * @param leftExpr      原表达式
     * @param rightExpr     变换后表达式
     * @param variableNames 自由变量名列表
     * @param randomSamples 随机采样次数
     * @param seed          确定性随机种子
     * @return 若所有测试向量下结果（含异常行为）完全一致则返回 true
     */
    public static boolean areEquivalent(
            Expression leftExpr,
            Expression rightExpr,
            List<String> variableNames,
            int randomSamples,
            long seed
    ) {
        if (leftExpr.getValueType() != rightExpr.getValueType()) {
            return false;
        }
        Expression.ValueType type = leftExpr.getValueType();
        DeterministicRandom random = new DeterministicRandom(seed);

        // 1. 边界值组合测试
        int boundaryCount = type == Expression.ValueType.LONG ? LONG_BOUNDARIES.length : INT_BOUNDARIES.length;
        for (int i = 0; i < boundaryCount; i++) {
            Map<String, Number> env = new LinkedHashMap<>();
            for (int v = 0; v < variableNames.size(); v++) {
                int idx = (i + v * 3) % boundaryCount;
                env.put(variableNames.get(v), type == Expression.ValueType.LONG ? LONG_BOUNDARIES[idx] : INT_BOUNDARIES[idx]);
            }
            if (!compareUnderEnv(leftExpr, rightExpr, env)) {
                return false;
            }
        }

        // 2. 确定性随机向量测试
        for (int s = 0; s < randomSamples; s++) {
            Map<String, Number> env = new LinkedHashMap<>();
            for (String var : variableNames) {
                env.put(var, type == Expression.ValueType.LONG ? random.nextLong() : random.nextInt());
            }
            if (!compareUnderEnv(leftExpr, rightExpr, env)) {
                return false;
            }
        }
        return true;
    }

    private static boolean compareUnderEnv(Expression left, Expression right, Map<String, Number> env) {
        Number lVal = null;
        Number rVal = null;
        RuntimeException lEx = null;
        RuntimeException rEx = null;
        try {
            lVal = ExpressionEvaluator.evaluate(left, env);
        } catch (RuntimeException ex) {
            lEx = ex;
        }
        try {
            rVal = ExpressionEvaluator.evaluate(right, env);
        } catch (RuntimeException ex) {
            rEx = ex;
        }
        if (lEx != null || rEx != null) {
            return lEx != null && rEx != null && lEx.getClass().equals(rEx.getClass());
        }
        if (lVal instanceof Float lf && rVal instanceof Float rf) {
            return Float.floatToRawIntBits(lf) == Float.floatToRawIntBits(rf);
        }
        if (lVal instanceof Double ld && rVal instanceof Double rd) {
            return Double.doubleToRawLongBits(ld) == Double.doubleToRawLongBits(rd);
        }
        return lVal != null && lVal.equals(rVal);
    }
}
