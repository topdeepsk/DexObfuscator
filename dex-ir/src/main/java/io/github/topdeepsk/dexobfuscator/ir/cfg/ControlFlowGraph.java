package io.github.topdeepsk.dexobfuscator.ir.cfg;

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
 * 方法级控制流图（CFG），提供前驱/后继查询、正常/异常边区分、逆后序（RPO）遍历与不可达块识别。
 */
public final class ControlFlowGraph {

    private final int entryBlockId;
    private final Map<Integer, BasicBlock> blocks;
    private final Map<Integer, List<ControlFlowEdge>> outgoingEdges;
    private final Map<Integer, List<ControlFlowEdge>> incomingEdges;
    private final List<ControlFlowEdge> allEdges;
    private final Set<Integer> exitBlockIds;
    private final Set<Integer> reachableBlockIds;

    public ControlFlowGraph(
            int entryBlockId,
            List<BasicBlock> blockList,
            List<ControlFlowEdge> edges,
            Set<Integer> exitBlockIds
    ) {
        this.entryBlockId = entryBlockId;
        Map<Integer, BasicBlock> blockMap = new LinkedHashMap<>();
        Map<Integer, List<ControlFlowEdge>> out = new LinkedHashMap<>();
        Map<Integer, List<ControlFlowEdge>> in = new LinkedHashMap<>();
        for (BasicBlock b : blockList) {
            blockMap.put(b.getId(), b);
            out.put(b.getId(), new ArrayList<>());
            in.put(b.getId(), new ArrayList<>());
        }
        List<ControlFlowEdge> edgeCopy = new ArrayList<>();
        for (ControlFlowEdge e : edges) {
            if (blockMap.containsKey(e.getSourceBlockId()) && blockMap.containsKey(e.getTargetBlockId())) {
                edgeCopy.add(e);
                out.get(e.getSourceBlockId()).add(e);
                in.get(e.getTargetBlockId()).add(e);
            }
        }
        this.blocks = Collections.unmodifiableMap(blockMap);
        Map<Integer, List<ControlFlowEdge>> outImmutable = new LinkedHashMap<>();
        Map<Integer, List<ControlFlowEdge>> inImmutable = new LinkedHashMap<>();
        for (Map.Entry<Integer, List<ControlFlowEdge>> entry : out.entrySet()) {
            outImmutable.put(entry.getKey(), Collections.unmodifiableList(entry.getValue()));
        }
        for (Map.Entry<Integer, List<ControlFlowEdge>> entry : in.entrySet()) {
            inImmutable.put(entry.getKey(), Collections.unmodifiableList(entry.getValue()));
        }
        this.outgoingEdges = Collections.unmodifiableMap(outImmutable);
        this.incomingEdges = Collections.unmodifiableMap(inImmutable);
        this.allEdges = Collections.unmodifiableList(edgeCopy);
        this.exitBlockIds = Collections.unmodifiableSet(new LinkedHashSet<>(exitBlockIds));
        this.reachableBlockIds = Collections.unmodifiableSet(computeReachable());
        for (BasicBlock b : blockList) {
            b.setReachable(this.reachableBlockIds.contains(b.getId()));
        }
    }

    private Set<Integer> computeReachable() {
        Set<Integer> visited = new LinkedHashSet<>();
        if (!blocks.containsKey(entryBlockId)) {
            return visited;
        }
        Deque<Integer> worklist = new ArrayDeque<>();
        visited.add(entryBlockId);
        worklist.add(entryBlockId);
        while (!worklist.isEmpty()) {
            int cur = worklist.poll();
            for (ControlFlowEdge edge : getOutgoingEdges(cur)) {
                if (visited.add(edge.getTargetBlockId())) {
                    worklist.add(edge.getTargetBlockId());
                }
            }
        }
        return visited;
    }

    public int getEntryBlockId() {
        return entryBlockId;
    }

    public BasicBlock getEntryBlock() {
        return blocks.get(entryBlockId);
    }

    public BasicBlock getBlock(int blockId) {
        return blocks.get(blockId);
    }

    public List<BasicBlock> getBlocks() {
        return new ArrayList<>(blocks.values());
    }

    public List<ControlFlowEdge> getAllEdges() {
        return allEdges;
    }

    public List<ControlFlowEdge> getOutgoingEdges(int blockId) {
        return outgoingEdges.getOrDefault(blockId, List.of());
    }

    public List<ControlFlowEdge> getIncomingEdges(int blockId) {
        return incomingEdges.getOrDefault(blockId, List.of());
    }

    public List<Integer> getSuccessorIds(int blockId) {
        Set<Integer> ids = new LinkedHashSet<>();
        for (ControlFlowEdge edge : getOutgoingEdges(blockId)) {
            ids.add(edge.getTargetBlockId());
        }
        return new ArrayList<>(ids);
    }

    public List<Integer> getNormalSuccessorIds(int blockId) {
        Set<Integer> ids = new LinkedHashSet<>();
        for (ControlFlowEdge edge : getOutgoingEdges(blockId)) {
            if (!edge.isExceptionEdge()) {
                ids.add(edge.getTargetBlockId());
            }
        }
        return new ArrayList<>(ids);
    }

    public List<Integer> getPredecessorIds(int blockId) {
        Set<Integer> ids = new LinkedHashSet<>();
        for (ControlFlowEdge edge : getIncomingEdges(blockId)) {
            ids.add(edge.getSourceBlockId());
        }
        return new ArrayList<>(ids);
    }

    public Set<Integer> getExitBlockIds() {
        return exitBlockIds;
    }

    public Set<Integer> getReachableBlockIds() {
        return reachableBlockIds;
    }

    public List<BasicBlock> getUnreachableBlocks() {
        List<BasicBlock> result = new ArrayList<>();
        for (BasicBlock b : blocks.values()) {
            if (!reachableBlockIds.contains(b.getId())) {
                result.add(b);
            }
        }
        return result;
    }

    /**
     * 计算从入口出发可达基本块的逆后序（Reverse Post-Order）排列，供支配树与正向数据流求解器使用。
     *
     * @return RPO 基本块 ID 列表
     */
    public List<Integer> computeReversePostOrder() {
        List<Integer> postOrder = new ArrayList<>();
        Set<Integer> visited = new LinkedHashSet<>();
        if (blocks.containsKey(entryBlockId)) {
            dfsPostOrder(entryBlockId, visited, postOrder);
        }
        Collections.reverse(postOrder);
        return postOrder;
    }

    private void dfsPostOrder(int blockId, Set<Integer> visited, List<Integer> postOrder) {
        visited.add(blockId);
        for (int succ : getSuccessorIds(blockId)) {
            if (!visited.contains(succ)) {
                dfsPostOrder(succ, visited, postOrder);
            }
        }
        postOrder.add(blockId);
    }
}
