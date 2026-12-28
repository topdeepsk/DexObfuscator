package io.github.topdeepsk.dexobfuscator.analysis.dom;

import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 基于 Cooper-Harvey-Kennedy 算法的支配树实现，计算直接支配者（idom）、支配树子节点与支配关系判定。
 */
public final class DominatorTree {

    private final int entryBlockId;
    private final Map<Integer, Integer> idomMap;
    private final Map<Integer, List<Integer>> childrenMap;
    private final List<Integer> rpoOrder;

    private DominatorTree(
            int entryBlockId,
            Map<Integer, Integer> idomMap,
            Map<Integer, List<Integer>> childrenMap,
            List<Integer> rpoOrder
    ) {
        this.entryBlockId = entryBlockId;
        this.idomMap = Collections.unmodifiableMap(idomMap);
        this.childrenMap = Collections.unmodifiableMap(childrenMap);
        this.rpoOrder = Collections.unmodifiableList(rpoOrder);
    }

    /**
     * 为给定 CFG 构建支配树。
     *
     * @param cfg 控制流图
     * @return 支配树实例
     */
    public static DominatorTree build(ControlFlowGraph cfg) {
        int entry = cfg.getEntryBlockId();
        List<Integer> rpo = cfg.computeReversePostOrder();
        Map<Integer, Integer> rpoIndex = new LinkedHashMap<>();
        for (int i = 0; i < rpo.size(); i++) {
            rpoIndex.put(rpo.get(i), i);
        }

        Map<Integer, Integer> idom = new LinkedHashMap<>();
        if (entry >= 0 && rpoIndex.containsKey(entry)) {
            idom.put(entry, entry);
        }

        boolean changed = true;
        while (changed) {
            changed = false;
            for (int b : rpo) {
                if (b == entry) {
                    continue;
                }
                Integer newIdom = null;
                for (int p : cfg.getPredecessorIds(b)) {
                    if (idom.containsKey(p)) {
                        newIdom = (newIdom == null) ? p : intersect(p, newIdom, idom, rpoIndex);
                    }
                }
                if (newIdom != null && !newIdom.equals(idom.get(b))) {
                    idom.put(b, newIdom);
                    changed = true;
                }
            }
        }

        Map<Integer, List<Integer>> children = new LinkedHashMap<>();
        for (int b : rpo) {
            children.put(b, new ArrayList<>());
        }
        for (Map.Entry<Integer, Integer> e : idom.entrySet()) {
            int node = e.getKey();
            int parent = e.getValue();
            if (node != parent && children.containsKey(parent)) {
                children.get(parent).add(node);
            }
        }
        Map<Integer, List<Integer>> immutableChildren = new LinkedHashMap<>();
        for (Map.Entry<Integer, List<Integer>> e : children.entrySet()) {
            immutableChildren.put(e.getKey(), Collections.unmodifiableList(e.getValue()));
        }
        return new DominatorTree(entry, idom, immutableChildren, rpo);
    }

    private static int intersect(int b1, int b2, Map<Integer, Integer> idom, Map<Integer, Integer> rpoIndex) {
        int finger1 = b1;
        int finger2 = b2;
        while (finger1 != finger2) {
            while (rpoIndex.getOrDefault(finger1, Integer.MAX_VALUE) > rpoIndex.getOrDefault(finger2, Integer.MAX_VALUE)) {
                Integer next = idom.get(finger1);
                if (next == null || next == finger1) break;
                finger1 = next;
            }
            while (rpoIndex.getOrDefault(finger2, Integer.MAX_VALUE) > rpoIndex.getOrDefault(finger1, Integer.MAX_VALUE)) {
                Integer next = idom.get(finger2);
                if (next == null || next == finger2) break;
                finger2 = next;
            }
            if (finger1 != finger2 && rpoIndex.getOrDefault(finger1, -1).equals(rpoIndex.getOrDefault(finger2, -1))) {
                break;
            }
        }
        return finger1;
    }

    public int getEntryBlockId() {
        return entryBlockId;
    }

    public Integer getImmediateDominator(int blockId) {
        return idomMap.get(blockId);
    }

    public List<Integer> getChildren(int blockId) {
        return childrenMap.getOrDefault(blockId, List.of());
    }

    public List<Integer> getRpoOrder() {
        return rpoOrder;
    }

    /**
     * 判断基本块 dom 是否支配基本块 node（含自反性 dom == node）。
     */
    public boolean dominates(int dom, int node) {
        if (dom == node) {
            return idomMap.containsKey(node);
        }
        Integer cur = node;
        int guard = 0;
        while (cur != null && guard++ <= idomMap.size() + 2) {
            Integer parent = idomMap.get(cur);
            if (parent == null) {
                return false;
            }
            if (parent == dom) {
                return true;
            }
            if (parent.equals(cur)) {
                return false;
            }
            cur = parent;
        }
        return false;
    }

    /**
     * 判断基本块 dom 是否严格支配 node（dom != node 且 dom 支配 node）。
     */
    public boolean strictlyDominates(int dom, int node) {
        return dom != node && dominates(dom, node);
    }

    /**
     * 计算基本块 node 的所有支配者集合。
     */
    public Set<Integer> getDominators(int node) {
        Set<Integer> result = new LinkedHashSet<>();
        Integer cur = node;
        int guard = 0;
        while (cur != null && guard++ <= idomMap.size() + 2) {
            result.add(cur);
            Integer parent = idomMap.get(cur);
            if (parent == null || parent.equals(cur)) {
                break;
            }
            cur = parent;
        }
        return result;
    }
}
