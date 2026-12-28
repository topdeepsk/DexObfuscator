package io.github.topdeepsk.dexobfuscator.analysis.dom;

import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 支配边界（Dominance Frontier）计算器，供 SSA Phi 节点插入位置计算使用。
 */
public final class DominanceFrontier {

    private final Map<Integer, Set<Integer>> frontierMap;

    private DominanceFrontier(Map<Integer, Set<Integer>> frontierMap) {
        this.frontierMap = Collections.unmodifiableMap(frontierMap);
    }

    /**
     * 基于 CFG 与支配树计算每个基本块的支配边界 DF(b)。
     */
    public static DominanceFrontier compute(ControlFlowGraph cfg, DominatorTree domTree) {
        Map<Integer, Set<Integer>> df = new LinkedHashMap<>();
        for (int b : domTree.getRpoOrder()) {
            df.put(b, new LinkedHashSet<>());
        }
        for (int b : domTree.getRpoOrder()) {
            List<Integer> preds = cfg.getPredecessorIds(b);
            if (preds.size() < 2) {
                continue;
            }
            Integer idomB = domTree.getImmediateDominator(b);
            for (int p : preds) {
                Integer runner = p;
                int guard = 0;
                while (runner != null && !runner.equals(idomB) && guard++ <= domTree.getRpoOrder().size() + 2) {
                    df.computeIfAbsent(runner, k -> new LinkedHashSet<>()).add(b);
                    Integer next = domTree.getImmediateDominator(runner);
                    if (next == null || next.equals(runner)) {
                        break;
                    }
                    runner = next;
                }
            }
        }
        Map<Integer, Set<Integer>> immutable = new LinkedHashMap<>();
        for (Map.Entry<Integer, Set<Integer>> e : df.entrySet()) {
            immutable.put(e.getKey(), Collections.unmodifiableSet(e.getValue()));
        }
        return new DominanceFrontier(immutable);
    }

    public Set<Integer> getFrontier(int blockId) {
        return frontierMap.getOrDefault(blockId, Set.of());
    }
}
