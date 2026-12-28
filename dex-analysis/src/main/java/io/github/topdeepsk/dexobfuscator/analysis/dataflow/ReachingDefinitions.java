package io.github.topdeepsk.dexobfuscator.analysis.dataflow;

import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 到达定值分析（Reaching Definitions），基于 BitSet 正向数据流追踪每个寄存器写入点能到达的所有程序位置。
 */
public final class ReachingDefinitions {

    /** 单个定值点描述（块 ID、指令下标、目标寄存器；blockId = -1 表示方法参数入口定值） */
    public record DefinitionSite(int defId, int blockId, int instructionIndex, int register, boolean wide) {
    }

    private final List<DefinitionSite> definitions;
    private final Map<Integer, BitSet> blockIn;
    private final Map<Integer, BitSet> blockOut;

    private ReachingDefinitions(List<DefinitionSite> definitions, Map<Integer, BitSet> blockIn, Map<Integer, BitSet> blockOut) {
        this.definitions = Collections.unmodifiableList(definitions);
        this.blockIn = Collections.unmodifiableMap(blockIn);
        this.blockOut = Collections.unmodifiableMap(blockOut);
    }

    public static ReachingDefinitions analyze(MethodIR method) {
        if (!method.hasImplementation()) {
            return new ReachingDefinitions(List.of(), Map.of(), Map.of());
        }
        ControlFlowGraph cfg = method.getOrBuildCfg();
        List<DefinitionSite> defs = new ArrayList<>();
        Map<Integer, BitSet> defsByReg = new LinkedHashMap<>();

        // 1. 登记方法参数入口定值
        BitSet entryDefs = new BitSet();
        for (int paramReg : method.getParameterRegisters()) {
            int defId = defs.size();
            boolean wide = method.getWideRegisters().contains(paramReg);
            defs.add(new DefinitionSite(defId, -1, -1, paramReg, wide));
            defsByReg.computeIfAbsent(paramReg, k -> new BitSet()).set(defId);
            entryDefs.set(defId);
        }

        // 2. 收集全部指令定值点
        Map<Integer, Map<Integer, Integer>> instrDefId = new LinkedHashMap<>();
        for (BasicBlock block : method.getBasicBlocks()) {
            Map<Integer, Integer> blockMap = new LinkedHashMap<>();
            for (int i = 0; i < block.getInstructions().size(); i++) {
                InstructionIR instr = block.getInstructions().get(i);
                for (RegisterAccess acc : instr.getRegisterAccesses()) {
                    if (acc.isWrite()) {
                        int defId = defs.size();
                        defs.add(new DefinitionSite(defId, block.getId(), i, acc.getRegister(), acc.isWide()));
                        defsByReg.computeIfAbsent(acc.getRegister(), k -> new BitSet()).set(defId);
                        blockMap.put(i, defId);
                    }
                }
            }
            instrDefId.put(block.getId(), blockMap);
        }

        // 3. 预计算各基本块 GEN / KILL
        Map<Integer, BitSet> genMap = new LinkedHashMap<>();
        Map<Integer, BitSet> killMap = new LinkedHashMap<>();
        for (BasicBlock block : method.getBasicBlocks()) {
            BitSet gen = new BitSet();
            BitSet kill = new BitSet();
            Map<Integer, Integer> blockDefs = instrDefId.getOrDefault(block.getId(), Map.of());
            for (int i = 0; i < block.getInstructions().size(); i++) {
                Integer defId = blockDefs.get(i);
                if (defId != null) {
                    DefinitionSite site = defs.get(defId);
                    BitSet sameRegDefs = defsByReg.getOrDefault(site.register(), new BitSet());
                    kill.or(sameRegDefs);
                    gen.andNot(sameRegDefs);
                    gen.set(defId);
                }
            }
            genMap.put(block.getId(), gen);
            killMap.put(block.getId(), kill);
        }

        DataFlowProblem<BitSet> problem = new DataFlowProblem<>() {
            @Override
            public Direction getDirection() {
                return Direction.FORWARD;
            }

            @Override
            public BitSet createBoundaryValue() {
                return (BitSet) entryDefs.clone();
            }

            @Override
            public BitSet createInitialValue() {
                return new BitSet();
            }

            @Override
            public BitSet meet(BitSet left, BitSet right) {
                BitSet res = (BitSet) left.clone();
                res.or(right);
                return res;
            }

            @Override
            public BitSet transfer(BasicBlock block, BitSet input) {
                BitSet out = (BitSet) input.clone();
                out.andNot(killMap.getOrDefault(block.getId(), new BitSet()));
                out.or(genMap.getOrDefault(block.getId(), new BitSet()));
                return out;
            }
        };

        DataFlowSolver.DataFlowResult<BitSet> solved = DataFlowSolver.solve(cfg, problem);
        return new ReachingDefinitions(defs, solved.getInStates(), solved.getOutStates());
    }

    public List<DefinitionSite> getDefinitions() {
        return definitions;
    }

    public BitSet getBlockIn(int blockId) {
        BitSet bs = blockIn.get(blockId);
        return bs == null ? new BitSet() : (BitSet) bs.clone();
    }

    public BitSet getBlockOut(int blockId) {
        BitSet bs = blockOut.get(blockId);
        return bs == null ? new BitSet() : (BitSet) bs.clone();
    }
}
