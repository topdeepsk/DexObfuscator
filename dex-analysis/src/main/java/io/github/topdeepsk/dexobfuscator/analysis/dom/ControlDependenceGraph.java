package io.github.topdeepsk.dexobfuscator.analysis.dom;

import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowEdge;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * 控制依赖图（Control Dependence Graph），基于后支配树计算节点间的控制依赖关系。
 */
public final class ControlDependenceGraph {

    private final Map<Integer, Set<Integer>> dependentsByController;

    private ControlDependenceGraph(Map<Integer, Set<Integer>> dependentsByController) {
        this.dependentsByController = Collections.unmodifiableMap(dependentsByController);
    }

    public static ControlDependenceGraph build(ControlFlowGraph cfg, PostDominatorTree pdom) {
        Map<Integer, Set<Integer>> map = new LinkedHashMap<>();
        for (ControlFlowEdge edge : cfg.getAllEdges()) {
            int a = edge.getSourceBlockId();
            int b = edge.getTargetBlockId();
            if (pdom.postDominates(b, a)) {
                continue;
            }
            Integer ipdomA = pdom.getImmediatePostDominator(a);
            Integer runner = b;
            int guard = 0;
            while (runner != null && !runner.equals(ipdomA) && runner != PostDominatorTree.VIRTUAL_EXIT_ID && guard++ < cfg.getBlocks().size() + 2) {
                map.computeIfAbsent(a, k -> new LinkedHashSet<>()).add(runner);
                Integer next = pdom.getImmediatePostDominator(runner);
                if (next == null || next.equals(runner)) {
                    break;
                }
                runner = next;
            }
        }
        Map<Integer, Set<Integer>> immutable = new LinkedHashMap<>();
        for (Map.Entry<Integer, Set<Integer>> e : map.entrySet()) {
            immutable.put(e.getKey(), Collections.unmodifiableSet(e.getValue()));
        }
        return new ControlDependenceGraph(immutable);
    }

    public Set<Integer> getControlDependents(int controllerBlockId) {
        return dependentsByController.getOrDefault(controllerBlockId, Set.of());
    }
}
