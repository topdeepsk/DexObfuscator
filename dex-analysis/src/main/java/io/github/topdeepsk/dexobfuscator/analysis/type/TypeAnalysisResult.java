package io.github.topdeepsk.dexobfuscator.analysis.type;

import java.util.Collections;
import java.util.Map;

/**
 * 方法级 Dalvik 类型分析结果，同时支持查询基本块入口/出口及指令级前/后寄存器类型。
 */
public final class TypeAnalysisResult {

    private final boolean backedByDexlib2;
    private final Map<Integer, TypeEnvironment> blockInTypes;
    private final Map<Integer, TypeEnvironment> blockOutTypes;
    private final Map<String, TypeEnvironment> preInstructionTypes;
    private final Map<String, TypeEnvironment> postInstructionTypes;
    private final boolean hasConflicts;

    public TypeAnalysisResult(
            boolean backedByDexlib2,
            Map<Integer, TypeEnvironment> blockInTypes,
            Map<Integer, TypeEnvironment> blockOutTypes,
            Map<String, TypeEnvironment> preInstructionTypes,
            Map<String, TypeEnvironment> postInstructionTypes,
            boolean hasConflicts
    ) {
        this.backedByDexlib2 = backedByDexlib2;
        this.blockInTypes = Collections.unmodifiableMap(blockInTypes);
        this.blockOutTypes = Collections.unmodifiableMap(blockOutTypes);
        this.preInstructionTypes = Collections.unmodifiableMap(preInstructionTypes);
        this.postInstructionTypes = Collections.unmodifiableMap(postInstructionTypes);
        this.hasConflicts = hasConflicts;
    }

    public static String instructionKey(int blockId, int instrIndex) {
        return blockId + ":" + instrIndex;
    }

    public boolean isBackedByDexlib2() {
        return backedByDexlib2;
    }

    public TypeEnvironment getBlockIn(int blockId) {
        return blockInTypes.get(blockId);
    }

    public TypeEnvironment getBlockOut(int blockId) {
        return blockOutTypes.get(blockId);
    }

    public TypeEnvironment getPreInstructionTypes(int blockId, int instrIndex) {
        return preInstructionTypes.get(instructionKey(blockId, instrIndex));
    }

    public TypeEnvironment getPostInstructionTypes(int blockId, int instrIndex) {
        return postInstructionTypes.get(instructionKey(blockId, instrIndex));
    }

    /**
     * 判断在指定指令执行前，目标寄存器是否严格确认为纯基本 32 位整型（非 ZERO/NULL/引用/浮点）。
     */
    public boolean isStrictlyIntBefore(int blockId, int instrIndex, int register) {
        TypeEnvironment env = getPreInstructionTypes(blockId, instrIndex);
        return env != null && env.get(register).isStrictlyPrimitiveInt();
    }

    /**
     * 判断在指定指令执行前，目标寄存器是否严格确认为 64 位长整型（long）。
     */
    public boolean isStrictlyLongBefore(int blockId, int instrIndex, int register) {
        TypeEnvironment env = getPreInstructionTypes(blockId, instrIndex);
        return env != null && env.get(register).isStrictlyPrimitiveLong();
    }

    /**
     * 判断在指定指令执行后，目标寄存器是否严格确认为纯基本 32 位整型。
     */
    public boolean isStrictlyIntAfter(int blockId, int instrIndex, int register) {
        TypeEnvironment env = getPostInstructionTypes(blockId, instrIndex);
        return env != null && env.get(register).isStrictlyPrimitiveInt();
    }

    public boolean hasConflicts() {
        return hasConflicts;
    }
}
