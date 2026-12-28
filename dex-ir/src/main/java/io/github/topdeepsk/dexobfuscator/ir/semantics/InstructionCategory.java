package io.github.topdeepsk.dexobfuscator.ir.semantics;

/**
 * Dalvik 指令语义大类枚举。
 */
public enum InstructionCategory {
    NOP,
    MOVE,
    MOVE_RESULT,
    MOVE_EXCEPTION,
    RETURN,
    CONST,
    MONITOR,
    CHECK_CAST,
    INSTANCE_OF,
    ARRAY_LENGTH,
    NEW_INSTANCE,
    NEW_ARRAY,
    FILLED_NEW_ARRAY,
    FILL_ARRAY_DATA,
    THROW,
    GOTO,
    SWITCH,
    COMPARE,
    CONDITIONAL_BRANCH,
    ARRAY_GET,
    ARRAY_PUT,
    INSTANCE_GET,
    INSTANCE_PUT,
    STATIC_GET,
    STATIC_PUT,
    INVOKE,
    UNARY_OP,
    BINARY_OP,
    BINARY_OP_2ADDR,
    BINARY_OP_LIT,
    PAYLOAD,
    UNKNOWN
}
