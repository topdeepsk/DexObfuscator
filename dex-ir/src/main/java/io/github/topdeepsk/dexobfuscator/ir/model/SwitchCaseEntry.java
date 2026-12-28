package io.github.topdeepsk.dexobfuscator.ir.model;

/**
 * switch 分支项（键值与目标基本块 ID 映射）。
 */
public final class SwitchCaseEntry {

    private final int key;
    private int targetBlockId;

    public SwitchCaseEntry(int key, int targetBlockId) {
        this.key = key;
        this.targetBlockId = targetBlockId;
    }

    public int getKey() {
        return key;
    }

    public int getTargetBlockId() {
        return targetBlockId;
    }

    public void setTargetBlockId(int targetBlockId) {
        this.targetBlockId = targetBlockId;
    }

    public SwitchCaseEntry deepCopy() {
        return new SwitchCaseEntry(key, targetBlockId);
    }
}
