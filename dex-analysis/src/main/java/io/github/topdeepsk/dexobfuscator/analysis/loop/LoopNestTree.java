package io.github.topdeepsk.dexobfuscator.analysis.loop;

import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * 循环嵌套树及基本块循环深度查询结果，指导 MBA/异常控制流等 Pass 对热点循环执行降级保护。
 */
public final class LoopNestTree {

    private final List<NaturalLoop> loops;
    private final Map<Integer, Integer> blockLoopDepth;
    private final boolean irreducible;

    public LoopNestTree(List<NaturalLoop> loops, Map<Integer, Integer> blockLoopDepth, boolean irreducible) {
        this.loops = Collections.unmodifiableList(loops);
        this.blockLoopDepth = Collections.unmodifiableMap(blockLoopDepth);
        this.irreducible = irreducible;
    }

    public List<NaturalLoop> getLoops() {
        return loops;
    }

    public int getLoopDepth(int blockId) {
        return blockLoopDepth.getOrDefault(blockId, 0);
    }

    public boolean isInLoop(int blockId) {
        return getLoopDepth(blockId) > 0;
    }

    public boolean isIrreducible() {
        return irreducible;
    }
}
