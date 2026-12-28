package io.github.topdeepsk.dexobfuscator.ir.model;

/**
 * 调试位置信息（源码行号或局部变量提示），用于在启用 preserveDebugInfo 时保留源码映射。
 */
public final class DebugPosition {

    private final int blockId;
    private final int instructionIndex;
    private final int lineNumber;
    private final String sourceFile;

    public DebugPosition(int blockId, int instructionIndex, int lineNumber, String sourceFile) {
        this.blockId = blockId;
        this.instructionIndex = instructionIndex;
        this.lineNumber = lineNumber;
        this.sourceFile = sourceFile;
    }

    public int getBlockId() {
        return blockId;
    }

    public int getInstructionIndex() {
        return instructionIndex;
    }

    public int getLineNumber() {
        return lineNumber;
    }

    public String getSourceFile() {
        return sourceFile;
    }

    public DebugPosition deepCopy() {
        return new DebugPosition(blockId, instructionIndex, lineNumber, sourceFile);
    }
}
