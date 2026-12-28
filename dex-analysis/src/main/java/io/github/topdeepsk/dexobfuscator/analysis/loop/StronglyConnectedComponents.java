package io.github.topdeepsk.dexobfuscator.analysis.loop;

import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 基于 Tarjan 算法的强连通分量（SCC）计算器，用于识别循环与不可约控制流子图。
 */
public final class StronglyConnectedComponents {

    private final List<Set<Integer>> components;

    private StronglyConnectedComponents(List<Set<Integer>> components) {
        this.components = Collections.unmodifiableList(components);
    }

    public static StronglyConnectedComponents compute(ControlFlowGraph cfg) {
        TarjanRunner runner = new TarjanRunner(cfg);
        return new StronglyConnectedComponents(runner.run());
    }

    public List<Set<Integer>> getComponents() {
        return components;
    }

    /**
     * 返回包含环的非平凡强连通分量（节点数 > 1 或存在自环）。
     */
    public List<Set<Integer>> getCyclicComponents(ControlFlowGraph cfg) {
        List<Set<Integer>> result = new ArrayList<>();
        for (Set<Integer> scc : components) {
            if (scc.size() > 1) {
                result.add(scc);
            } else if (scc.size() == 1) {
                int only = scc.iterator().next();
                if (cfg.getSuccessorIds(only).contains(only)) {
                    result.add(scc);
                }
            }
        }
        return result;
    }

    private static final class TarjanRunner {
        private final ControlFlowGraph cfg;
        private int index = 0;
        private final Map<Integer, Integer> indices = new LinkedHashMap<>();
        private final Map<Integer, Integer> lowlink = new LinkedHashMap<>();
        private final Deque<Integer> stack = new ArrayDeque<>();
        private final Set<Integer> onStack = new LinkedHashSet<>();
        private final List<Set<Integer>> sccs = new ArrayList<>();

        TarjanRunner(ControlFlowGraph cfg) {
            this.cfg = cfg;
        }

        List<Set<Integer>> run() {
            for (BasicBlock b : cfg.getBlocks()) {
                if (!indices.containsKey(b.getId())) {
                    strongConnect(b.getId());
                }
            }
            return sccs;
        }

        private void strongConnect(int v) {
            indices.put(v, index);
            lowlink.put(v, index);
            index++;
            stack.push(v);
            onStack.add(v);

            for (int w : cfg.getSuccessorIds(v)) {
                if (!indices.containsKey(w)) {
                    strongConnect(w);
                    lowlink.put(v, Math.min(lowlink.get(v), lowlink.get(w)));
                } else if (onStack.contains(w)) {
                    lowlink.put(v, Math.min(lowlink.get(v), indices.get(w)));
                }
            }

            if (lowlink.get(v).equals(indices.get(v))) {
                Set<Integer> comp = new LinkedHashSet<>();
                while (true) {
                    int w = stack.pop();
                    onStack.remove(w);
                    comp.add(w);
                    if (w == v) break;
                }
                sccs.add(Collections.unmodifiableSet(comp));
            }
        }
    }
}
