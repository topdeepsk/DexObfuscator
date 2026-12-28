package io.github.topdeepsk.dexobfuscator.analysis.loop;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 自然循环描述模型：包含循环头、回边源块集合、循环体基本块集合、出口块及嵌套深度。
 */
public final class NaturalLoop {

    private final int headerBlockId;
    private final Set<Integer> backEdgeSources;
    private final Set<Integer> bodyBlockIds;
    private final Set<Integer> exitBlockIds;
    private int nestingDepth;

    public NaturalLoop(int headerBlockId, Set<Integer> backEdgeSources, Set<Integer> bodyBlockIds, Set<Integer> exitBlockIds) {
        this.headerBlockId = headerBlockId;
        this.backEdgeSources = Collections.unmodifiableSet(new LinkedHashSet<>(backEdgeSources));
        this.bodyBlockIds = Collections.unmodifiableSet(new LinkedHashSet<>(bodyBlockIds));
        this.exitBlockIds = Collections.unmodifiableSet(new LinkedHashSet<>(exitBlockIds));
        this.nestingDepth = 1;
    }

    public int getHeaderBlockId() {
        return headerBlockId;
    }

    public Set<Integer> getBackEdgeSources() {
        return backEdgeSources;
    }

    public Set<Integer> getBodyBlockIds() {
        return bodyBlockIds;
    }

    public Set<Integer> getExitBlockIds() {
        return exitBlockIds;
    }

    public int getNestingDepth() {
        return nestingDepth;
    }

    public void setNestingDepth(int nestingDepth) {
        this.nestingDepth = nestingDepth;
    }

    public boolean contains(int blockId) {
        return bodyBlockIds.contains(blockId);
    }
}
