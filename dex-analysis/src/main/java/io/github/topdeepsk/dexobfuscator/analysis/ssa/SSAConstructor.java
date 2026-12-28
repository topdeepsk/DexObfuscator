package io.github.topdeepsk.dexobfuscator.analysis.ssa;

import io.github.topdeepsk.dexobfuscator.analysis.dom.DominanceFrontier;
import io.github.topdeepsk.dexobfuscator.analysis.dom.DominatorTree;
import io.github.topdeepsk.dexobfuscator.analysis.liveness.LivenessAnalyzer;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 剪枝 SSA（Pruned SSA）构造器，基于 Cytron 算法在支配边界插入 Phi 节点并沿支配树执行单赋值重命名。
 */
public final class SSAConstructor {

    private SSAConstructor() {
    }

    /**
     * 为指定方法构造 Pruned SSA 形式。
     *
     * @param method 方法 IR
     * @return SSAForm 实例
     */
    public static SSAForm construct(MethodIR method) {
        if (!method.hasImplementation()) {
            return new SSAForm(method, Map.of(), Map.of(), Map.of(), Map.of(), Map.of(), 0);
        }
        ControlFlowGraph cfg = method.getOrBuildCfg();
        DominatorTree domTree = DominatorTree.build(cfg);
        DominanceFrontier frontier = DominanceFrontier.compute(cfg, domTree);
        LivenessAnalyzer.LivenessResult liveness = LivenessAnalyzer.analyze(method);

        // 1. 收集每个寄存器被定义的基本块集合及是否宽寄存器
        Map<Integer, Set<Integer>> defBlocksByReg = new LinkedHashMap<>();
        Set<Integer> wideRegs = new LinkedHashSet<>(method.getWideRegisters());
        for (int p : method.getParameterRegisters()) {
            defBlocksByReg.computeIfAbsent(p, k -> new LinkedHashSet<>()).add(cfg.getEntryBlockId());
        }
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                for (RegisterAccess acc : instr.getRegisterAccesses()) {
                    if (acc.isWrite()) {
                        defBlocksByReg.computeIfAbsent(acc.getRegister(), k -> new LinkedHashSet<>()).add(block.getId());
                        if (acc.isWide()) {
                            wideRegs.add(acc.getRegister());
                        }
                    }
                }
            }
        }

        // 2. 在支配边界插入 Pruned Phi 节点（仅在目标块入口活跃时插入）
        Map<Integer, Map<Integer, PhiNode>> phiTable = new LinkedHashMap<>();
        for (BasicBlock b : method.getBasicBlocks()) {
            phiTable.put(b.getId(), new LinkedHashMap<>());
        }
        for (Map.Entry<Integer, Set<Integer>> e : defBlocksByReg.entrySet()) {
            int reg = e.getKey();
            Deque<Integer> work = new ArrayDeque<>(e.getValue());
            Set<Integer> everAdded = new LinkedHashSet<>(e.getValue());
            Set<Integer> hasPhi = new LinkedHashSet<>();

            while (!work.isEmpty()) {
                int defBlock = work.poll();
                for (int y : frontier.getFrontier(defBlock)) {
                    BitSet liveInY = liveness.getBlockLiveIn(y);
                    if (!liveInY.get(reg)) {
                        continue;
                    }
                    if (hasPhi.add(y)) {
                        phiTable.computeIfAbsent(y, k -> new LinkedHashMap<>())
                                .put(reg, new PhiNode(y, reg, wideRegs.contains(reg)));
                        if (everAdded.add(y)) {
                            work.add(y);
                        }
                    }
                }
            }
        }

        // 3. 沿支配树执行 SSA 变量重命名
        Renamer renamer = new Renamer(cfg, domTree, phiTable, method.getParameterRegisters());
        renamer.renameAll();

        Map<Integer, List<PhiNode>> phisByBlock = new LinkedHashMap<>();
        for (Map.Entry<Integer, Map<Integer, PhiNode>> e : phiTable.entrySet()) {
            phisByBlock.put(e.getKey(), Collections.unmodifiableList(new ArrayList<>(e.getValue().values())));
        }

        return new SSAForm(
                method,
                phisByBlock,
                renamer.ssaVarToOrigReg,
                renamer.ssaVarDefBlock,
                renamer.instrDefSsaVar,
                renamer.instrUseSsaVars,
                renamer.nextSsaId
        );
    }

    private static final class Renamer {
        private final ControlFlowGraph cfg;
        private final DominatorTree domTree;
        private final Map<Integer, Map<Integer, PhiNode>> phiTable;
        private final Map<Integer, Deque<Integer>> stacks = new LinkedHashMap<>();
        private final Map<Integer, Integer> ssaVarToOrigReg = new LinkedHashMap<>();
        private final Map<Integer, Integer> ssaVarDefBlock = new LinkedHashMap<>();
        private final Map<String, Integer> instrDefSsaVar = new LinkedHashMap<>();
        private final Map<String, List<Integer>> instrUseSsaVars = new LinkedHashMap<>();
        private int nextSsaId = 0;

        Renamer(
                ControlFlowGraph cfg,
                DominatorTree domTree,
                Map<Integer, Map<Integer, PhiNode>> phiTable,
                List<Integer> paramRegs
        ) {
            this.cfg = cfg;
            this.domTree = domTree;
            this.phiTable = phiTable;
            for (int p : paramRegs) {
                newVersion(p, cfg.getEntryBlockId());
            }
        }

        void renameAll() {
            int entry = cfg.getEntryBlockId();
            if (entry >= 0) {
                renameBlock(entry);
            }
        }

        private int newVersion(int origReg, int defBlockId) {
            int id = nextSsaId++;
            ssaVarToOrigReg.put(id, origReg);
            ssaVarDefBlock.put(id, defBlockId);
            stacks.computeIfAbsent(origReg, k -> new ArrayDeque<>()).push(id);
            return id;
        }

        private int currentVersion(int origReg, int fallbackBlockId) {
            Deque<Integer> stack = stacks.get(origReg);
            if (stack == null || stack.isEmpty()) {
                return newVersion(origReg, fallbackBlockId);
            }
            return stack.peek();
        }

        private void renameBlock(int blockId) {
            BasicBlock block = cfg.getBlock(blockId);
            if (block == null) {
                return;
            }
            List<Integer> pushedRegs = new ArrayList<>();

            // 为本块 Phi 节点分配新版本
            for (PhiNode phi : phiTable.getOrDefault(blockId, Map.of()).values()) {
                int ssaVar = newVersion(phi.getOriginalRegister(), blockId);
                phi.setResultSsaVar(ssaVar);
                pushedRegs.add(phi.getOriginalRegister());
            }

            // 顺序重命名指令的读取与写入
            List<InstructionIR> instrs = block.getInstructions();
            for (int i = 0; i < instrs.size(); i++) {
                InstructionIR instr = instrs.get(i);
                String key = SSAForm.instrKey(blockId, i);
                List<Integer> useVars = new ArrayList<>();
                for (RegisterAccess acc : instr.getRegisterAccesses()) {
                    if (acc.isRead()) {
                        useVars.add(currentVersion(acc.getRegister(), blockId));
                    }
                }
                if (!useVars.isEmpty()) {
                    instrUseSsaVars.put(key, Collections.unmodifiableList(useVars));
                }
                for (RegisterAccess acc : instr.getRegisterAccesses()) {
                    if (acc.isWrite()) {
                        int defVar = newVersion(acc.getRegister(), blockId);
                        instrDefSsaVar.put(key, defVar);
                        pushedRegs.add(acc.getRegister());
                    }
                }
            }

            // 填充后继基本块中所有 Phi 节点来自当前前驱块的入参
            for (int succ : cfg.getSuccessorIds(blockId)) {
                for (PhiNode phi : phiTable.getOrDefault(succ, Map.of()).values()) {
                    phi.putIncoming(blockId, currentVersion(phi.getOriginalRegister(), blockId));
                }
            }

            // 递归重命名支配树子节点
            for (int child : domTree.getChildren(blockId)) {
                renameBlock(child);
            }

            // 回溯弹出当前块压栈的版本
            for (int i = pushedRegs.size() - 1; i >= 0; i--) {
                Deque<Integer> stack = stacks.get(pushedRegs.get(i));
                if (stack != null && !stack.isEmpty()) {
                    stack.pop();
                }
            }
        }
    }
}
