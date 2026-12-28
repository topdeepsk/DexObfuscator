package io.github.topdeepsk.dexobfuscator.analysis.type;

import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState.Kind;

import java.util.Map;

/**
 * Dalvik 寄存器类型格合并器，严格实现 ART 验证器的类型汇合语义，对缺失外部类采取保守合并。
 */
public final class TypeMerger {

    private final Map<String, String> superClassMap;

    public TypeMerger(Map<String, String> superClassMap) {
        this.superClassMap = superClassMap == null ? Map.of() : superClassMap;
    }

    /**
     * 计算两个类型状态在控制流汇合点的最小上界（LUB）。
     *
     * @param a 类型 A
     * @param b 类型 B
     * @return 合并后的类型状态
     */
    public TypeState merge(TypeState a, TypeState b) {
        if (a == null || a.getKind() == Kind.UNKNOWN) {
            return b == null ? TypeState.UNKNOWN : b;
        }
        if (b == null || b.getKind() == Kind.UNKNOWN) {
            return a;
        }
        if (a.equals(b)) {
            return a;
        }
        if (a.isConflict() || b.isConflict()) {
            return TypeState.CONFLICT;
        }

        Kind ka = a.getKind();
        Kind kb = b.getKind();

        // ZERO 可与任意 32 位基本类型或引用类型兼容合并
        if (ka == Kind.ZERO) {
            return mergeZeroWith(b);
        }
        if (kb == Kind.ZERO) {
            return mergeZeroWith(a);
        }

        // NULL 仅可与引用类型或 ZERO 合并
        if (ka == Kind.NULL) {
            return kb == Kind.REFERENCE ? b : (kb == Kind.NULL ? TypeState.NULL : TypeState.CONFLICT);
        }
        if (kb == Kind.NULL) {
            return ka == Kind.REFERENCE ? a : TypeState.CONFLICT;
        }

        // 32 位整型子格合并（BOOLEAN/BYTE/CHAR/SHORT/INT）
        if (a.isStrictlyPrimitiveInt() && b.isStrictlyPrimitiveInt()) {
            return mergePrimitiveInts(ka, kb);
        }

        // 32 位 INT 与 FLOAT 在 Dalvik 寄存器槽位中同为单字非引用，汇合冲突时按保守冲突或上界处理
        if ((a.isStrictlyPrimitiveInt() && kb == Kind.FLOAT) || (ka == Kind.FLOAT && b.isStrictlyPrimitiveInt())) {
            return TypeState.CONFLICT;
        }

        // 宽类型必须严格匹配高低槽
        if (ka == Kind.LONG && kb == Kind.LONG) return TypeState.LONG;
        if (ka == Kind.LONG_HI && kb == Kind.LONG_HI) return TypeState.LONG_HI;
        if (ka == Kind.DOUBLE && kb == Kind.DOUBLE) return TypeState.DOUBLE;
        if (ka == Kind.DOUBLE_HI && kb == Kind.DOUBLE_HI) return TypeState.DOUBLE_HI;

        // 引用类型最小公共父类（LCA）合并；缺失外部类时保守退化为 Ljava/lang/Object;
        if (ka == Kind.REFERENCE && kb == Kind.REFERENCE) {
            return TypeState.reference(findCommonSuperclass(a.getReferenceDescriptor(), b.getReferenceDescriptor()));
        }

        // 未初始化引用与已初始化或不同类型合并均视为冲突
        return TypeState.CONFLICT;
    }

    private TypeState mergeZeroWith(TypeState other) {
        return switch (other.getKind()) {
            case ZERO -> TypeState.ZERO;
            case BOOLEAN -> TypeState.BOOLEAN;
            case BYTE -> TypeState.BYTE;
            case CHAR -> TypeState.CHAR;
            case SHORT -> TypeState.SHORT;
            case INT -> TypeState.INT;
            case FLOAT -> TypeState.FLOAT;
            case NULL -> TypeState.NULL;
            case REFERENCE -> other;
            default -> TypeState.CONFLICT;
        };
    }

    private TypeState mergePrimitiveInts(Kind a, Kind b) {
        if (a == Kind.INT || b == Kind.INT) {
            return TypeState.INT;
        }
        if (a == Kind.CHAR || b == Kind.CHAR) {
            return (a == Kind.BOOLEAN || b == Kind.BOOLEAN) ? TypeState.CHAR : TypeState.INT;
        }
        if (a == Kind.SHORT || b == Kind.SHORT) {
            return TypeState.SHORT;
        }
        if (a == Kind.BYTE || b == Kind.BYTE) {
            return TypeState.BYTE;
        }
        return TypeState.INT;
    }

    private String findCommonSuperclass(String descA, String descB) {
        if (descA == null || descB == null) {
            return "Ljava/lang/Object;";
        }
        if (descA.equals(descB)) {
            return descA;
        }
        if ("Ljava/lang/Object;".equals(descA) || "Ljava/lang/Object;".equals(descB)) {
            return "Ljava/lang/Object;";
        }
        // 沿已知父类链求最近公共祖先；若中途遇到缺失外部类则保守返回 Object
        java.util.Set<String> ancestorsA = new java.util.LinkedHashSet<>();
        String cur = descA;
        int guard = 0;
        while (cur != null && guard++ < 64) {
            ancestorsA.add(cur);
            cur = superClassMap.get(cur);
        }
        cur = descB;
        guard = 0;
        while (cur != null && guard++ < 64) {
            if (ancestorsA.contains(cur)) {
                return cur;
            }
            cur = superClassMap.get(cur);
        }
        return "Ljava/lang/Object;";
    }
}
