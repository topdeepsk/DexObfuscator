package io.github.topdeepsk.dexobfuscator.analysis.dom;

import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 后支配树（Post-Dominator Tree），通过引入虚拟出口节点统一处理多出口、不可达块与无限循环。
 */
public final class PostDominatorTree {

    public static final int VIRTUAL_EXIT_ID = -999999;

    private final Map<Integer, Integer> ipdomMap;

    private PostDominatorTree(Map<Integer, Integer> ipdomMap) {
        this.ipdomMap = Collections.unmodifiableMap(ipdomMap);
    }

    /**
     * 在反向 CFG 上构建后支配树。
     */
    public static PostDominatorTree build(ControlFlowGraph cfg) {
        Map<Integer, Set<Integer>> revSuccs = new LinkedHashMap<>();
        Map<Integer, Set<Integer>> revPreds = new LinkedHashMap<>();

        revSuccs.put(VIRTUAL_EXIT_ID, new LinkedHashSet<>());
        revPreds.put(VIRTUAL_EXIT_ID, new LinkedHashSet<>());

        for (BasicBlock b : cfg.getBlocks()) {
            revSuccs.put(b.getId(), new LinkedHashSet<>());
            revPreds.put(b.getId(), new LinkedHashSet<>());
        }

        for (BasicBlock b : cfg.getBlocks()) {
            int id = b.getId();
            List<Integer> succs = cfg.getSuccessorIds(id);
            if (succs.isEmpty() || cfg.getExitBlockIds().contains(id)) {
                revSuccs.get(VIRTUAL_EXIT_ID).add(id);
                revPreds.get(id).add(VIRTUAL_EXIT_ID);
            }
            for (int s : succs) {
                revSuccs.get(s).add(id);
                revPreds.get(id).add(s);
            }
        }

        // 若存在无限循环导致部分可达块无法从虚拟出口反向到达，则将其保守挂接至虚拟出口
        List<Integer> revPostOrder = new ArrayList<>();
        Set<Integer> visited = new LinkedHashSet<>();
        dfs(VIRTUAL_EXIT_ID, revSuccs, visited, revPostOrder);
        for (BasicBlock b : cfg.getBlocks()) {
            if (!visited.contains(b.getId())) {
                revSuccs.get(VIRTUAL_EXIT_ID).add(b.getId());
                revPreds.get(b.getId()).add(VIRTUAL_EXIT_ID);
                dfs(b.getId(), revSuccs, visited, revPostOrder);
            }
        }
        Collections.reverse(revPostOrder);

        Map<Integer, Integer> rpoIdx = new LinkedHashMap<>();
        for (int i = 0; i < revPostOrder.size(); i++) {
            rpoIdx.put(revPostOrder.get(i), i);
        }

        Map<Integer, Integer> ipdom = new LinkedHashMap<>();
        ipdom.put(VIRTUAL_EXIT_ID, VIRTUAL_EXIT_ID);

        boolean changed = true;
        while (changed) {
            changed = false;
            for (int n : revPostOrder) {
                if (n == VIRTUAL_EXIT_ID) continue;
                Integer newIpdom = null;
                for (int p : revPreds.getOrDefault(n, Set.of())) {
                    if (ipdom.containsKey(p)) {
                        newIpdom = (newIpdom == null) ? p : intersect(p, newIpdom, ipdom, rpoIdx);
                    }
                }
                if (newIpdom != null && !newIpdom.equals(ipdom.get(n))) {
                    ipdom.put(n, newIpdom);
                    changed = true;
                }
            }
        }
        return new PostDominatorTree(ipdom);
    }

    private static void dfs(int node, Map<Integer, Set<Integer>> adj, Set<Integer> visited, List<Integer> postOrder) {
        visited.add(node);
        for (int next : adj.getOrDefault(node, Set.of())) {
            if (!visited.contains(next)) {
                dfs(next, adj, visited, postOrder);
            }
        }
        postOrder.add(node);
    }

    private static int intersect(int a, int b, Map<Integer, Integer> ipdom, Map<Integer, Integer> rpoIdx) {
        int f1 = a;
        int f2 = b;
        while (f1 != f2) {
            while (rpoIdx.getOrDefault(f1, Integer.MAX_VALUE) > rpoIdx.getOrDefault(f2, Integer.MAX_VALUE)) {
                Integer p = ipdom.get(f1);
                if (p == null || p == f1) break;
                f1 = p;
            }
            while (rpoIdx.getOrDefault(f2, Integer.MAX_VALUE) > rpoIdx.getOrDefault(f1, Integer.MAX_VALUE)) {
                Integer p = ipdom.get(f2);
                if (p == null || p == f2) break;
                f2 = p;
            }
            if (f1 != f2 && rpoIdx.getOrDefault(f1, -1).equals(rpoIdx.getOrDefault(f2, -1))) {
                break;
            }
        }
        return f1;
    }

    public Integer getImmediatePostDominator(int blockId) {
        return ipdomMap.get(blockId);
    }

    public boolean postDominates(int pdom, int node) {
        if (pdom == node) return ipdomMap.containsKey(node);
        Integer cur = node;
        int guard = 0;
        while (cur != null && guard++ <= ipdomMap.size() + 2) {
            Integer next = ipdomMap.get(cur);
            if (next == null) return false;
            if (next == pdom) return true;
            if (next.equals(cur)) return false;
            cur = next;
        }
        return false;
    }
}
