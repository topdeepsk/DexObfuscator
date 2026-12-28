package io.github.topdeepsk.dexobfuscator.analysis.type;

import java.util.Objects;

/**
 * Dalvik 寄存器类型格状态模型，精确区分 ZERO 与 NULL、窄基本类型、宽寄存器高低半槽、引用类型及未初始化对象。
 */
public final class TypeState {

    /** Dalvik 完整类型格类别 */
    public enum Kind {
        UNKNOWN,
        CONFLICT,
        ZERO,
        BOOLEAN,
        BYTE,
        CHAR,
        SHORT,
        INT,
        FLOAT,
        LONG,
        LONG_HI,
        DOUBLE,
        DOUBLE_HI,
        REFERENCE,
        NULL,
        UNINITIALIZED_REFERENCE,
        UNINITIALIZED_THIS
    }

    public static final TypeState UNKNOWN = new TypeState(Kind.UNKNOWN, null);
    public static final TypeState CONFLICT = new TypeState(Kind.CONFLICT, null);
    public static final TypeState ZERO = new TypeState(Kind.ZERO, null);
    public static final TypeState BOOLEAN = new TypeState(Kind.BOOLEAN, "Z");
    public static final TypeState BYTE = new TypeState(Kind.BYTE, "B");
    public static final TypeState CHAR = new TypeState(Kind.CHAR, "C");
    public static final TypeState SHORT = new TypeState(Kind.SHORT, "S");
    public static final TypeState INT = new TypeState(Kind.INT, "I");
    public static final TypeState FLOAT = new TypeState(Kind.FLOAT, "F");
    public static final TypeState LONG = new TypeState(Kind.LONG, "J");
    public static final TypeState LONG_HI = new TypeState(Kind.LONG_HI, "J_HI");
    public static final TypeState DOUBLE = new TypeState(Kind.DOUBLE, "D");
    public static final TypeState DOUBLE_HI = new TypeState(Kind.DOUBLE_HI, "D_HI");
    public static final TypeState NULL = new TypeState(Kind.NULL, "Ljava/lang/Object;");
    public static final TypeState OBJECT = new TypeState(Kind.REFERENCE, "Ljava/lang/Object;");

    private final Kind kind;
    private final String referenceDescriptor;

    public TypeState(Kind kind, String referenceDescriptor) {
        this.kind = Objects.requireNonNull(kind, "类型类别不能为空");
        this.referenceDescriptor = referenceDescriptor;
    }

    public static TypeState reference(String descriptor) {
        return new TypeState(Kind.REFERENCE, descriptor == null ? "Ljava/lang/Object;" : descriptor);
    }

    public static TypeState uninitializedRef(String descriptor) {
        return new TypeState(Kind.UNINITIALIZED_REFERENCE, descriptor == null ? "Ljava/lang/Object;" : descriptor);
    }

    public static TypeState uninitializedThis(String descriptor) {
        return new TypeState(Kind.UNINITIALIZED_THIS, descriptor == null ? "Ljava/lang/Object;" : descriptor);
    }

    /**
     * 将 Dalvik 类型描述符映射为对应的 TypeState。
     *
     * @param descriptor Dalvik 类型描述符
     * @return TypeState
     */
    public static TypeState fromDescriptor(String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) {
            return UNKNOWN;
        }
        return switch (descriptor) {
            case "Z" -> BOOLEAN;
            case "B" -> BYTE;
            case "C" -> CHAR;
            case "S" -> SHORT;
            case "I" -> INT;
            case "F" -> FLOAT;
            case "J" -> LONG;
            case "D" -> DOUBLE;
            case "V" -> UNKNOWN;
            default -> reference(descriptor);
        };
    }

    public Kind getKind() {
        return kind;
    }

    public String getReferenceDescriptor() {
        return referenceDescriptor;
    }

    /**
     * 判断是否为纯 32 位整型家族（严格排除 ZERO/NULL/FLOAT/REFERENCE/UNKNOWN/CONFLICT）。
     * 只有当该返回值为 true 时，才允许对该寄存器执行 MBA 或算术指令替换。
     */
    public boolean isStrictlyPrimitiveInt() {
        return kind == Kind.INT || kind == Kind.SHORT || kind == Kind.CHAR || kind == Kind.BYTE || kind == Kind.BOOLEAN;
    }

    /**
     * 判断是否可作为整型使用（包含 ZERO，但不包含 NULL/REFERENCE）。
     */
    public boolean isIntegerCompatible() {
        return isStrictlyPrimitiveInt() || kind == Kind.ZERO;
    }

    public boolean isStrictlyPrimitiveLong() {
        return kind == Kind.LONG;
    }

    public boolean isWideLow() {
        return kind == Kind.LONG || kind == Kind.DOUBLE;
    }

    public boolean isWideHigh() {
        return kind == Kind.LONG_HI || kind == Kind.DOUBLE_HI;
    }

    public boolean isReferenceLike() {
        return kind == Kind.REFERENCE || kind == Kind.NULL || kind == Kind.ZERO
                || kind == Kind.UNINITIALIZED_REFERENCE || kind == Kind.UNINITIALIZED_THIS;
    }

    public boolean isUninitialized() {
        return kind == Kind.UNINITIALIZED_REFERENCE || kind == Kind.UNINITIALIZED_THIS;
    }

    public boolean isConflict() {
        return kind == Kind.CONFLICT;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof TypeState other)) return false;
        return kind == other.kind && Objects.equals(referenceDescriptor, other.referenceDescriptor);
    }

    @Override
    public int hashCode() {
        return Objects.hash(kind, referenceDescriptor);
    }

    @Override
    public String toString() {
        return referenceDescriptor != null && (kind == Kind.REFERENCE || kind == Kind.UNINITIALIZED_REFERENCE || kind == Kind.UNINITIALIZED_THIS)
                ? kind.name() + "(" + referenceDescriptor + ")"
                : kind.name();
    }
}
