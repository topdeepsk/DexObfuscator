package io.github.topdeepsk.dexobfuscator.analysis.dataflow;

import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowEdge;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;

import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 通用 WorkList 不动点数据流求解器，支持正向/反向传播与异常控制流边。
 */
public final class DataFlowSolver {

    private DataFlowSolver() {
    }

    /**
     * 数据流求解结果容器。
     *
     * @param <T> 数据流事实类型
     */
    public static final class DataFlowResult<T> {
        private final Map<Integer, T> inStates;
        private final Map<Integer, T> outStates;
        private final int iterations;

        public DataFlowResult(Map<Integer, T> inStates, Map<Integer, T> outStates, int iterations) {
            this.inStates = Collections.unmodifiableMap(inStates);
            this.outStates = Collections.unmodifiableMap(outStates);
            this.iterations = iterations;
        }

        public T getIn(int blockId) {
            return inStates.get(blockId);
        }

        public T getOut(int blockId) {
            return outStates.get(blockId);
        }

        public Map<Integer, T> getInStates() {
            return inStates;
        }

        public Map<Integer, T> getOutStates() {
            return outStates;
        }

        public int getIterations() {
            return iterations;
        }
    }

    /**
     * 对指定 CFG 运行通用不动点求解，带最大迭代步数保护防止病态图死循环。
     *
     * @param cfg     控制流图
     * @param problem 数据流问题定义
     * @param <T>     数据流事实类型
     * @return 收敛后的各基本块 IN / OUT 状态
     */
    public static <T> DataFlowResult<T> solve(ControlFlowGraph cfg, DataFlowProblem<T> problem) {
        Map<Integer, T> inMap = new LinkedHashMap<>();
        Map<Integer, T> outMap = new LinkedHashMap<>();
        List<BasicBlock> blocks = cfg.getBlocks();
        if (blocks.isEmpty()) {
            return new DataFlowResult<>(inMap, outMap, 0);
        }

        boolean forward = problem.getDirection() == DataFlowProblem.Direction.FORWARD;
        boolean includeExc = problem.includeExceptionEdges();

        for (BasicBlock b : blocks) {
            int id = b.getId();
            if (forward) {
                inMap.put(id, id == cfg.getEntryBlockId() ? problem.createBoundaryValue() : problem.createInitialValue());
                outMap.put(id, problem.createInitialValue());
            } else {
                inMap.put(id, problem.createInitialValue());
                outMap.put(id, cfg.getExitBlockIds().contains(id) ? problem.createBoundaryValue() : problem.createInitialValue());
            }
        }

        Deque<Integer> worklist = new ArrayDeque<>();
        Set<Integer> inQueue = new LinkedHashSet<>();
        List<Integer> order = cfg.computeReversePostOrder();
        if (!forward) {
            List<Integer> reversed = new java.util.ArrayList<>(order);
            Collections.reverse(reversed);
            order = reversed;
        }
        for (int id : order) {
            worklist.add(id);
            inQueue.add(id);
        }
        // 补入不可达基本块以保证映射完整
        for (BasicBlock b : blocks) {
            if (inQueue.add(b.getId())) {
                worklist.add(b.getId());
            }
        }

        int maxIterations = Math.max(512, blocks.size() * 64);
        int iterations = 0;

        while (!worklist.isEmpty() && iterations < maxIterations) {
            iterations++;
            int bid = worklist.poll();
            inQueue.remove(bid);
            BasicBlock block = cfg.getBlock(bid);
            if (block == null) {
                continue;
            }

            if (forward) {
                T mergedIn = (bid == cfg.getEntryBlockId()) ? problem.createBoundaryValue() : problem.createInitialValue();
                boolean first = (bid == cfg.getEntryBlockId());
                for (ControlFlowEdge edge : cfg.getIncomingEdges(bid)) {
                    if (!includeExc && edge.isExceptionEdge()) {
                        continue;
                    }
                    T predOut = outMap.get(edge.getSourceBlockId());
                    mergedIn = first ? problem.meet(mergedIn, predOut) : predOut;
                    first = true;
                }
                inMap.put(bid, mergedIn);
                T newOut = problem.transfer(block, mergedIn);
                if (!newOut.equals(outMap.get(bid))) {
                    outMap.put(bid, newOut);
                    for (ControlFlowEdge edge : cfg.getOutgoingEdges(bid)) {
                        if (!includeExc && edge.isExceptionEdge()) {
                            continue;
                        }
                        if (inQueue.add(edge.getTargetBlockId())) {
                            worklist.add(edge.getTargetBlockId());
                        }
                    }
                }
            } else {
                T mergedOut = cfg.getExitBlockIds().contains(bid) ? problem.createBoundaryValue() : problem.createInitialValue();
                boolean first = cfg.getExitBlockIds().contains(bid);
                for (ControlFlowEdge edge : cfg.getOutgoingEdges(bid)) {
                    if (!includeExc && edge.isExceptionEdge()) {
                        continue;
                    }
                    T succIn = inMap.get(edge.getTargetBlockId());
                    mergedOut = first ? problem.meet(mergedOut, succIn) : succIn;
                    first = true;
                }
                outMap.put(bid, mergedOut);
                T newIn = problem.transfer(block, mergedOut);
                if (!newIn.equals(inMap.get(bid))) {
                    inMap.put(bid, newIn);
                    for (ControlFlowEdge edge : cfg.getIncomingEdges(bid)) {
                        if (!includeExc && edge.isExceptionEdge()) {
                            continue;
                        }
                        if (inQueue.add(edge.getSourceBlockId())) {
                            worklist.add(edge.getSourceBlockId());
                        }
                    }
                }
            }
        }

        return new DataFlowResult<>(inMap, outMap, iterations);
    }
}
