package io.github.topdeepsk.dexobfuscator.analysis.ssa;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SSA 消除器（SSA Destructor），将 Phi 节点转换为前驱基本块尾部的顺序复制指令序列。
 */
public final class SSADestructor {

    private SSADestructor() {
    }

    /**
     * 执行 SSA 消除：按各前驱边汇集 Phi 并行赋值，经由 ParallelCopyResolver 破环后插入合法 move 指令。
     *
     * @param ssaForm        SSA 视图
     * @param ssaToRegMap    每个 SSA 变量的目标寄存器映射（若为 null 则回落到原始寄存器）
     * @return 插入的 move 指令总数
     */
    public static int destruct(SSAForm ssaForm, Map<Integer, Integer> ssaToRegMap) {
        MethodIR method = ssaForm.getMethod();
        if (!method.hasImplementation()) {
            return 0;
        }
        ControlFlowGraph cfg = method.getOrBuildCfg();
        Map<Integer, Map<Integer, Integer>> copiesByPred = new LinkedHashMap<>();
        Map<Integer, Map<Integer, Boolean>> wideByPred = new LinkedHashMap<>();

        for (Map.Entry<Integer, List<PhiNode>> entry : ssaForm.getPhisByBlock().entrySet()) {
            for (PhiNode phi : entry.getValue()) {
                int dstReg = resolveReg(phi.getResultSsaVar(), ssaForm, ssaToRegMap);
                for (Map.Entry<Integer, Integer> inc : phi.getIncomingByPredBlock().entrySet()) {
                    int predBlockId = inc.getKey();
                    int srcReg = resolveReg(inc.getValue(), ssaForm, ssaToRegMap);
                    if (dstReg != srcReg) {
                        copiesByPred.computeIfAbsent(predBlockId, k -> new LinkedHashMap<>()).put(dstReg, srcReg);
                        wideByPred.computeIfAbsent(predBlockId, k -> new LinkedHashMap<>()).put(dstReg, phi.isWide());
                    }
                }
            }
        }

        int inserted = 0;
        for (Map.Entry<Integer, Map<Integer, Integer>> e : copiesByPred.entrySet()) {
            BasicBlock predBlock = cfg.getBlock(e.getKey());
            if (predBlock == null || e.getValue().isEmpty()) {
                continue;
            }
            boolean needsWideScratch = wideByPred.getOrDefault(e.getKey(), Map.of()).containsValue(true);
            int scratch = method.allocateVirtualRegister(needsWideScratch);
            List<ParallelCopyResolver.CopyOp> seq = ParallelCopyResolver.sequentialize(
                    e.getValue(), wideByPred.getOrDefault(e.getKey(), Map.of()), scratch
            );
            int insertPos = predBlock.getInstructions().size();
            if (insertPos > 0 && predBlock.getLastInstruction().getOpcodeInfo().getEffect().isTerminator()) {
                insertPos--;
            }
            for (ParallelCopyResolver.CopyOp op : seq) {
                Opcode moveOp = op.wide() ? Opcode.MOVE_WIDE_16 : Opcode.MOVE_16;
                InstructionIR moveInstr = InstructionIR.simple(moveOp, op.dst(), op.src());
                moveInstr.setId(method.allocateInstructionId());
                predBlock.getInstructions().add(insertPos++, moveInstr);
                inserted++;
            }
        }
        if (inserted > 0) {
            method.invalidateCfg();
        }
        return inserted;
    }

    private static int resolveReg(int ssaVar, SSAForm form, Map<Integer, Integer> overrideMap) {
        if (overrideMap != null && overrideMap.containsKey(ssaVar)) {
            return overrideMap.get(ssaVar);
        }
        return form.getSsaVarToOriginalReg().getOrDefault(ssaVar, 0);
    }
}
