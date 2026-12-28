package io.github.topdeepsk.dexobfuscator.analysis.liveness;

import io.github.topdeepsk.dexobfuscator.analysis.dataflow.DataFlowProblem;
import io.github.topdeepsk.dexobfuscator.analysis.dataflow.DataFlowSolver;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;

import java.util.BitSet;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 寄存器活性分析器（基于 BitSet 反向数据流），计算基本块级与指令级 USE/DEF/LIVE_IN/LIVE_OUT、
 * 线性活跃区间（LiveInterval）以及寄存器干涉图（InterferenceGraph），正确处理宽寄存器双槽位与同指令读写。
 */
public final class LivenessAnalyzer {

    private LivenessAnalyzer() {
    }

    /** 单个虚拟寄存器的线性活跃区间 [startPoint, endPoint] */
    public static final class LiveInterval {
        private final int register;
        private int startPoint;
        private int endPoint;
        private boolean wide;

        public LiveInterval(int register, int startPoint, int endPoint, boolean wide) {
            this.register = register;
            this.startPoint = startPoint;
            this.endPoint = endPoint;
            this.wide = wide;
        }

        public int getRegister() {
            return register;
        }

        public int getStartPoint() {
            return startPoint;
        }

        public int getEndPoint() {
            return endPoint;
        }

        public boolean isWide() {
            return wide;
        }

        public void expand(int point, boolean isWide) {
            this.startPoint = Math.min(this.startPoint, point);
            this.endPoint = Math.max(this.endPoint, point);
            this.wide |= isWide;
        }

        public boolean overlaps(LiveInterval other) {
            return this.startPoint <= other.endPoint && other.startPoint <= this.endPoint;
        }
    }

    /** 无向寄存器干涉图 */
    public static final class InterferenceGraph {
        private final Map<Integer, Set<Integer>> adjacency;

        public InterferenceGraph(Map<Integer, Set<Integer>> adjacency) {
            Map<Integer, Set<Integer>> copy = new LinkedHashMap<>();
            for (Map.Entry<Integer, Set<Integer>> e : adjacency.entrySet()) {
                copy.put(e.getKey(), Collections.unmodifiableSet(new LinkedHashSet<>(e.getValue())));
            }
            this.adjacency = Collections.unmodifiableMap(copy);
        }

        public boolean interferes(int regA, int regB) {
            return adjacency.getOrDefault(regA, Set.of()).contains(regB);
        }

        public Set<Integer> getNeighbors(int reg) {
            return adjacency.getOrDefault(reg, Set.of());
        }

        public Map<Integer, Set<Integer>> getAdjacency() {
            return adjacency;
        }
    }

    /** 活性分析完整结果 */
    public static final class LivenessResult {
        private final Map<Integer, BitSet> blockLiveIn;
        private final Map<Integer, BitSet> blockLiveOut;
        private final Map<String, BitSet> instructionLiveIn;
        private final Map<String, BitSet> instructionLiveOut;
        private final Map<Integer, LiveInterval> liveIntervals;
        private final InterferenceGraph interferenceGraph;

        public LivenessResult(
                Map<Integer, BitSet> blockLiveIn,
                Map<Integer, BitSet> blockLiveOut,
                Map<String, BitSet> instructionLiveIn,
                Map<String, BitSet> instructionLiveOut,
                Map<Integer, LiveInterval> liveIntervals,
                InterferenceGraph interferenceGraph
        ) {
            this.blockLiveIn = Collections.unmodifiableMap(blockLiveIn);
            this.blockLiveOut = Collections.unmodifiableMap(blockLiveOut);
            this.instructionLiveIn = Collections.unmodifiableMap(instructionLiveIn);
            this.instructionLiveOut = Collections.unmodifiableMap(instructionLiveOut);
            this.liveIntervals = Collections.unmodifiableMap(liveIntervals);
            this.interferenceGraph = interferenceGraph;
        }

        public static String instrKey(int blockId, int instrIdx) {
            return blockId + ":" + instrIdx;
        }

        public BitSet getBlockLiveIn(int blockId) {
            BitSet bs = blockLiveIn.get(blockId);
            return bs == null ? new BitSet() : (BitSet) bs.clone();
        }

        public BitSet getBlockLiveOut(int blockId) {
            BitSet bs = blockLiveOut.get(blockId);
            return bs == null ? new BitSet() : (BitSet) bs.clone();
        }

        public BitSet getInstructionLiveIn(int blockId, int instrIdx) {
            BitSet bs = instructionLiveIn.get(instrKey(blockId, instrIdx));
            return bs == null ? new BitSet() : (BitSet) bs.clone();
        }

        public BitSet getInstructionLiveOut(int blockId, int instrIdx) {
            BitSet bs = instructionLiveOut.get(instrKey(blockId, instrIdx));
            return bs == null ? new BitSet() : (BitSet) bs.clone();
        }

        public boolean isLiveBefore(int blockId, int instrIdx, int register) {
            BitSet bs = instructionLiveIn.get(instrKey(blockId, instrIdx));
            return bs != null && bs.get(register);
        }

        public boolean isLiveAfter(int blockId, int instrIdx, int register) {
            BitSet bs = instructionLiveOut.get(instrKey(blockId, instrIdx));
            return bs != null && bs.get(register);
        }

        public Map<Integer, LiveInterval> getLiveIntervals() {
            return liveIntervals;
        }

        public InterferenceGraph getInterferenceGraph() {
            return interferenceGraph;
        }
    }

    /**
     * 对给定方法执行完整活性分析并生成活跃区间与干涉图。
     *
     * @param method 方法 IR
     * @return 活性分析结果
     */
    public static LivenessResult analyze(MethodIR method) {
        if (!method.hasImplementation()) {
            return new LivenessResult(Map.of(), Map.of(), Map.of(), Map.of(), Map.of(), new InterferenceGraph(Map.of()));
        }
        ControlFlowGraph cfg = method.getOrBuildCfg();

        // 预计算各基本块的 USE 与 DEF 集合（精确处理同指令先读后写以及宽双槽位）
        Map<Integer, BitSet> blockUse = new LinkedHashMap<>();
        Map<Integer, BitSet> blockDef = new LinkedHashMap<>();
        for (BasicBlock block : method.getBasicBlocks()) {
            BitSet use = new BitSet();
            BitSet def = new BitSet();
            for (InstructionIR instr : block.getInstructions()) {
                List<RegisterAccess> accesses = instr.getRegisterAccesses();
                // 先处理本指令读取（若尚未在本块中被定义，则计入向上暴露使用 USE）
                for (RegisterAccess acc : accesses) {
                    if (acc.isRead()) {
                        markRegisterIfNotDefined(acc, def, use);
                    }
                }
                // 再处理本指令写入（计入 DEF）
                for (RegisterAccess acc : accesses) {
                    if (acc.isWrite()) {
                        setRegisterBits(def, acc.getRegister(), acc.isWide());
                    }
                }
            }
            blockUse.put(block.getId(), use);
            blockDef.put(block.getId(), def);
        }

        DataFlowProblem<BitSet> problem = new DataFlowProblem<>() {
            @Override
            public Direction getDirection() {
                return Direction.BACKWARD;
            }

            @Override
            public BitSet createBoundaryValue() {
                return new BitSet();
            }

            @Override
            public BitSet createInitialValue() {
                return new BitSet();
            }

            @Override
            public BitSet meet(BitSet left, BitSet right) {
                BitSet merged = (BitSet) left.clone();
                merged.or(right);
                return merged;
            }

            @Override
            public BitSet transfer(BasicBlock block, BitSet outState) {
                BitSet in = (BitSet) outState.clone();
                in.andNot(blockDef.getOrDefault(block.getId(), new BitSet()));
                in.or(blockUse.getOrDefault(block.getId(), new BitSet()));
                return in;
            }
        };

        DataFlowSolver.DataFlowResult<BitSet> solved = DataFlowSolver.solve(cfg, problem);

        // 精细计算指令级 LIVE_IN / LIVE_OUT、线性活跃区间及干涉图
        Map<String, BitSet> instrLiveIn = new LinkedHashMap<>();
        Map<String, BitSet> instrLiveOut = new LinkedHashMap<>();
        Map<Integer, LiveInterval> intervals = new LinkedHashMap<>();
        Map<Integer, Set<Integer>> interference = new LinkedHashMap<>();
        Set<Integer> wideRegs = new LinkedHashSet<>(method.getWideRegisters());

        // 为参数在程序点 0 初始化活跃区间
        for (int p : method.getParameterRegisters()) {
            intervals.put(p, new LiveInterval(p, 0, 0, wideRegs.contains(p)));
        }

        int linearPoint = 1;
        Map<Integer, Integer> blockStartPoint = new LinkedHashMap<>();
        for (BasicBlock block : method.getBasicBlocks()) {
            blockStartPoint.put(block.getId(), linearPoint);
            linearPoint += Math.max(1, block.getInstructions().size());
        }

        for (BasicBlock block : method.getBasicBlocks()) {
            int basePoint = blockStartPoint.get(block.getId());
            BitSet live = (BitSet) solved.getOut(block.getId()).clone();
            List<InstructionIR> instrs = block.getInstructions();
            for (int i = instrs.size() - 1; i >= 0; i--) {
                int pt = basePoint + i;
                InstructionIR instr = instrs.get(i);
                String key = LivenessResult.instrKey(block.getId(), i);
                instrLiveOut.put(key, (BitSet) live.clone());

                List<RegisterAccess> accesses = instr.getRegisterAccesses();
                // 写入寄存器与当前出口活跃寄存器彼此干涉
                for (RegisterAccess acc : accesses) {
                    if (acc.isWrite()) {
                        if (acc.isWide()) wideRegs.add(acc.getRegister());
                        expandInterval(intervals, acc.getRegister(), pt, acc.isWide());
                        addInterferenceWithBitSet(interference, acc.getRegister(), live);
                        if (acc.isWide()) {
                            addInterferenceWithBitSet(interference, acc.getRegister() + 1, live);
                        }
                        clearRegisterBits(live, acc.getRegister(), acc.isWide());
                    }
                }
                for (RegisterAccess acc : accesses) {
                    if (acc.isRead()) {
                        if (acc.isWide()) wideRegs.add(acc.getRegister());
                        expandInterval(intervals, acc.getRegister(), pt, acc.isWide());
                        setRegisterBits(live, acc.getRegister(), acc.isWide());
                    }
                }
                // 扩展该指令处全部活跃寄存器的区间
                for (int r = live.nextSetBit(0); r >= 0; r = live.nextSetBit(r + 1)) {
                    expandInterval(intervals, r, pt, wideRegs.contains(r));
                }
                instrLiveIn.put(key, (BitSet) live.clone());
            }
        }

        // 所有同时在基本块入口活跃的寄存器彼此干涉
        for (BitSet inSet : solved.getInStates().values()) {
            for (int r = inSet.nextSetBit(0); r >= 0; r = inSet.nextSetBit(r + 1)) {
                addInterferenceWithBitSet(interference, r, inSet);
            }
        }

        return new LivenessResult(
                solved.getInStates(),
                solved.getOutStates(),
                instrLiveIn,
                instrLiveOut,
                intervals,
                new InterferenceGraph(interference)
        );
    }

    private static void markRegisterIfNotDefined(RegisterAccess acc, BitSet def, BitSet use) {
        int r = acc.getRegister();
        if (!def.get(r)) {
            use.set(r);
        }
        if (acc.isWide() && !def.get(r + 1)) {
            use.set(r + 1);
        }
    }

    private static void setRegisterBits(BitSet bs, int reg, boolean wide) {
        if (reg >= 0) {
            bs.set(reg);
            if (wide) bs.set(reg + 1);
        }
    }

    private static void clearRegisterBits(BitSet bs, int reg, boolean wide) {
        if (reg >= 0) {
            bs.clear(reg);
            if (wide) bs.clear(reg + 1);
        }
    }

    private static void expandInterval(Map<Integer, LiveInterval> intervals, int reg, int point, boolean wide) {
        LiveInterval existing = intervals.get(reg);
        if (existing == null) {
            intervals.put(reg, new LiveInterval(reg, point, point, wide));
        } else {
            existing.expand(point, wide);
        }
    }

    private static void addInterferenceWithBitSet(Map<Integer, Set<Integer>> graph, int reg, BitSet liveSet) {
        graph.computeIfAbsent(reg, k -> new LinkedHashSet<>());
        for (int other = liveSet.nextSetBit(0); other >= 0; other = liveSet.nextSetBit(other + 1)) {
            if (other != reg) {
                graph.computeIfAbsent(reg, k -> new LinkedHashSet<>()).add(other);
                graph.computeIfAbsent(other, k -> new LinkedHashSet<>()).add(reg);
            }
        }
    }
}
