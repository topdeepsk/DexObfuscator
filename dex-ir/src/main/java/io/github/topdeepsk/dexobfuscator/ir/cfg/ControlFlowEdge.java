package io.github.topdeepsk.dexobfuscator.ir.cfg;

/**
 * 控制流图有向边模型，显式区分正常直落、跳转、条件分支、switch、异常与返回/抛出边。
 */
public final class ControlFlowEdge {

    /** 控制流边语义类型 */
    public enum EdgeType {
        FALL_THROUGH,
        GOTO,
        IF_TRUE,
        IF_FALSE,
        SWITCH_CASE,
        SWITCH_DEFAULT,
        EXCEPTION,
        RETURN,
        THROW
    }

    private final int sourceBlockId;
    private final int targetBlockId;
    private final EdgeType type;
    private final String label;

    public ControlFlowEdge(int sourceBlockId, int targetBlockId, EdgeType type, String label) {
        this.sourceBlockId = sourceBlockId;
        this.targetBlockId = targetBlockId;
        this.type = type;
        this.label = label == null ? "" : label;
    }

    public int getSourceBlockId() {
        return sourceBlockId;
    }

    public int getTargetBlockId() {
        return targetBlockId;
    }

    public EdgeType getType() {
        return type;
    }

    public String getLabel() {
        return label;
    }

    public boolean isExceptionEdge() {
        return type == EdgeType.EXCEPTION;
    }

    @Override
    public String toString() {
        return "BB" + sourceBlockId + " -[" + type + (label.isEmpty() ? "" : ":" + label) + "]-> BB" + targetBlockId;
    }
}
