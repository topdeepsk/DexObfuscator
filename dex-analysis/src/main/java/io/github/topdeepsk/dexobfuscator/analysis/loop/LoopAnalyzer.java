package io.github.topdeepsk.dexobfuscator.analysis.loop;

import io.github.topdeepsk.dexobfuscator.analysis.dom.DominatorTree;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowEdge;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 自然循环与不可约图分析器：识别回边、构造自然循环体、计算循环嵌套深度并探测多入口不可约环。
 */
public final class LoopAnalyzer {

    private LoopAnalyzer() {
    }

    public static LoopNestTree analyze(ControlFlowGraph cfg, DominatorTree domTree) {
        // 按循环头聚合所有回边 n -> h（其中 h 支配 n）
        Map<Integer, Set<Integer>> headerToSources = new LinkedHashMap<>();
        for (ControlFlowEdge edge : cfg.getAllEdges()) {
            int src = edge.getSourceBlockId();
            int dst = edge.getTargetBlockId();
            if (domTree.dominates(dst, src)) {
                headerToSources.computeIfAbsent(dst, k -> new LinkedHashSet<>()).add(src);
            }
        }

        List<NaturalLoop> loops = new ArrayList<>();
        for (Map.Entry<Integer, Set<Integer>> e : headerToSources.entrySet()) {
            int header = e.getKey();
            Set<Integer> sources = e.getValue();
            Set<Integer> body = new LinkedHashSet<>();
            body.add(header);
            Deque<Integer> work = new ArrayDeque<>();
            for (int src : sources) {
                if (body.add(src)) {
                    work.add(src);
                }
            }
            while (!work.isEmpty()) {
                int cur = work.poll();
                for (int pred : cfg.getPredecessorIds(cur)) {
                    if (body.add(pred)) {
                        work.add(pred);
                    }
                }
            }
            Set<Integer> exits = new LinkedHashSet<>();
            for (int b : body) {
                for (int succ : cfg.getSuccessorIds(b)) {
                    if (!body.contains(succ)) {
                        exits.add(b);
                    }
                }
            }
            loops.add(new NaturalLoop(header, sources, body, exits));
        }

        // 计算循环嵌套深度与每个基本块的循环深度
        Map<Integer, Integer> blockDepth = new LinkedHashMap<>();
        for (NaturalLoop loop : loops) {
            int depth = 1;
            for (NaturalLoop other : loops) {
                if (other != loop && other.getBodyBlockIds().containsAll(loop.getBodyBlockIds())
                        && other.getBodyBlockIds().size() > loop.getBodyBlockIds().size()) {
                    depth++;
                }
            }
            loop.setNestingDepth(depth);
            for (int b : loop.getBodyBlockIds()) {
                blockDepth.merge(b, depth, Math::max);
            }
        }

        // 结合 SCC 判断是否存在不可约环（即非平凡 SCC 存在多个从 SCC 外部进入的入口节点）
        StronglyConnectedComponents scc = StronglyConnectedComponents.compute(cfg);
        boolean irreducible = false;
        for (Set<Integer> comp : scc.getCyclicComponents(cfg)) {
            int entryCount = 0;
            for (int node : comp) {
                if (node == cfg.getEntryBlockId()) {
                    entryCount++;
                    continue;
                }
                for (int pred : cfg.getPredecessorIds(node)) {
                    if (!comp.contains(pred)) {
                        entryCount++;
                        break;
                    }
                }
            }
            if (entryCount > 1) {
                irreducible = true;
                break;
            }
        }

        return new LoopNestTree(loops, blockDepth, irreducible);
    }
}
