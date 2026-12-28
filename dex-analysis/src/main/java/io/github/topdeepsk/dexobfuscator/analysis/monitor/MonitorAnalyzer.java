package io.github.topdeepsk.dexobfuscator.analysis.monitor;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowEdge;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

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
 * 同步锁（monitor-enter / monitor-exit）平衡性与保护区间分析器。
 * 识别所有处于锁持有期间的基本块，防止控制流平坦化、异常混淆或方法拆分破坏同步锁配对。
 */
public final class MonitorAnalyzer {

    private MonitorAnalyzer() {
    }

    /**
     * 同步锁分析结果。
     */
    public static final class MonitorAnalysisResult {
        private final boolean hasMonitors;
        private final Map<Integer, Integer> entryDepthByBlock;
        private final Map<Integer, Integer> exitDepthByBlock;
        private final Set<Integer> lockedBlocks;
        private final List<String> issues;

        public MonitorAnalysisResult(
                boolean hasMonitors,
                Map<Integer, Integer> entryDepthByBlock,
                Map<Integer, Integer> exitDepthByBlock,
                Set<Integer> lockedBlocks,
                List<String> issues
        ) {
            this.hasMonitors = hasMonitors;
            this.entryDepthByBlock = Collections.unmodifiableMap(entryDepthByBlock);
            this.exitDepthByBlock = Collections.unmodifiableMap(exitDepthByBlock);
            this.lockedBlocks = Collections.unmodifiableSet(lockedBlocks);
            this.issues = Collections.unmodifiableList(issues);
        }

        public boolean hasMonitors() {
            return hasMonitors;
        }

        public int getEntryDepth(int blockId) {
            return entryDepthByBlock.getOrDefault(blockId, 0);
        }

        public int getExitDepth(int blockId) {
            return exitDepthByBlock.getOrDefault(blockId, 0);
        }

        public Set<Integer> getLockedBlocks() {
            return lockedBlocks;
        }

        public boolean isBlockInMonitorRegion(int blockId) {
            return lockedBlocks.contains(blockId);
        }

        public List<String> getIssues() {
            return issues;
        }

        public boolean isBalanced() {
            return issues.isEmpty();
        }
    }

    /**
     * 分析方法内所有 monitor-enter / monitor-exit 的锁深度传播与配对情况。
     *
     * @param method 方法 IR
     * @return 同步锁分析结果
     */
    public static MonitorAnalysisResult analyze(MethodIR method) {
        if (!method.hasImplementation()) {
            return new MonitorAnalysisResult(false, Map.of(), Map.of(), Set.of(), List.of());
        }
        ControlFlowGraph cfg = method.getOrBuildCfg();
        int enterCount = 0;
        int exitCount = 0;
        for (BasicBlock b : method.getBasicBlocks()) {
            for (InstructionIR instr : b.getInstructions()) {
                if (instr.getOpcode() == Opcode.MONITOR_ENTER) enterCount++;
                if (instr.getOpcode() == Opcode.MONITOR_EXIT) exitCount++;
            }
        }
        boolean hasMonitors = enterCount > 0 || exitCount > 0;
        if (!hasMonitors) {
            return new MonitorAnalysisResult(false, Map.of(), Map.of(), Set.of(), List.of());
        }

        Map<Integer, Integer> inDepth = new LinkedHashMap<>();
        Map<Integer, Integer> outDepth = new LinkedHashMap<>();
        Set<Integer> lockedBlocks = new LinkedHashSet<>();
        List<String> issues = new ArrayList<>();

        Deque<Integer> worklist = new ArrayDeque<>();
        int entryId = cfg.getEntryBlockId();
        inDepth.put(entryId, 0);
        worklist.add(entryId);

        while (!worklist.isEmpty()) {
            int bid = worklist.poll();
            BasicBlock block = cfg.getBlock(bid);
            if (block == null) {
                continue;
            }
            int depth = inDepth.getOrDefault(bid, 0);
            int maxDepthInBlock = depth;
            boolean negativeDetected = false;
            for (InstructionIR instr : block.getInstructions()) {
                if (instr.getOpcode() == Opcode.MONITOR_ENTER) {
                    depth++;
                    maxDepthInBlock = Math.max(maxDepthInBlock, depth);
                } else if (instr.getOpcode() == Opcode.MONITOR_EXIT) {
                    depth--;
                    if (depth < 0) {
                        negativeDetected = true;
                        depth = 0;
                    }
                }
            }
            if (negativeDetected) {
                issues.add("基本块 BB" + bid + " 出现多余的 monitor-exit（锁深度小于 0）");
            }
            if (maxDepthInBlock > 0 || depth > 0) {
                lockedBlocks.add(bid);
            }
            outDepth.put(bid, depth);

            // 检查正常返回出口是否仍持有未释放的锁
            InstructionIR last = block.getLastInstruction();
            if (last != null && last.getOpcode().name.startsWith("return") && depth > 0) {
                issues.add("基本块 BB" + bid + " 在返回前仍持有未释放的同步锁（剩余深度=" + depth + "）");
            }

            for (ControlFlowEdge edge : cfg.getOutgoingEdges(bid)) {
                int succ = edge.getTargetBlockId();
                // 异常边可能由块中已加锁指令触发，保守传播块内最大锁深度或出口深度
                int propagated = edge.isExceptionEdge() ? Math.max(inDepth.getOrDefault(bid, 0), depth) : depth;
                Integer existing = inDepth.get(succ);
                if (existing == null) {
                    inDepth.put(succ, propagated);
                    worklist.add(succ);
                } else if (propagated > existing) {
                    inDepth.put(succ, propagated);
                    worklist.add(succ);
                }
            }
        }

        if (enterCount > 0 && exitCount == 0) {
            issues.add("方法包含 monitor-enter 但完全缺少对应的 monitor-exit");
        }
        return new MonitorAnalysisResult(true, inDepth, outDepth, lockedBlocks, issues);
    }
}
