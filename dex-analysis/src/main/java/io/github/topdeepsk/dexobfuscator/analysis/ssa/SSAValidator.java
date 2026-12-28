package io.github.topdeepsk.dexobfuscator.analysis.ssa;

import io.github.topdeepsk.dexobfuscator.analysis.dom.DominatorTree;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * SSA 形式合法性验证器，校验静态单赋值、支配性约束以及 Phi 节点前驱完整性。
 */
public final class SSAValidator {

    private SSAValidator() {
    }

    /**
     * 校验给定 SSAForm 是否满足全部 SSA 数学不变量。
     *
     * @param ssaForm     SSA 视图
     * @param diagnostics 诊断收集器
     * @return 校验通过返回 true
     */
    public static boolean validate(SSAForm ssaForm, DiagnosticCollector diagnostics) {
        MethodIR method = ssaForm.getMethod();
        if (!method.hasImplementation()) {
            return true;
        }
        ControlFlowGraph cfg = method.getOrBuildCfg();
        DominatorTree domTree = DominatorTree.build(cfg);
        boolean valid = true;

        Set<Integer> definedVars = new HashSet<>();
        for (BasicBlock block : method.getBasicBlocks()) {
            if (!block.isReachable()) {
                continue;
            }
            List<Integer> preds = cfg.getPredecessorIds(block.getId());
            for (PhiNode phi : ssaForm.getPhis(block.getId())) {
                if (phi.getResultSsaVar() < 0) {
                    valid = false;
                    diagnostics.error("SSA", "SSA_PHI_UNASSIGNED", "BB" + block.getId() + " 中的 Phi 节点未分配目标 SSA 变量",
                            method.getDefiningClass(), method.getSignature(), null, phi.toString());
                } else if (!definedVars.add(phi.getResultSsaVar())) {
                    valid = false;
                    diagnostics.error("SSA", "SSA_DUP_DEF", "SSA 变量 s" + phi.getResultSsaVar() + " 存在多次定值",
                            method.getDefiningClass(), method.getSignature(), null, null);
                }
                for (int pred : preds) {
                    if (cfg.getReachableBlockIds().contains(pred) && !phi.getIncomingByPredBlock().containsKey(pred)) {
                        valid = false;
                        diagnostics.error("SSA", "SSA_PHI_MISSING_PRED", "BB" + block.getId() + " 的 Phi 节点缺少前驱 BB" + pred + " 的入参",
                                method.getDefiningClass(), method.getSignature(), null, phi.toString());
                    }
                }
            }

            for (int i = 0; i < block.getInstructions().size(); i++) {
                Integer def = ssaForm.getInstructionDefSsaVar(block.getId(), i);
                if (def != null && !definedVars.add(def)) {
                    valid = false;
                    diagnostics.error("SSA", "SSA_DUP_DEF", "SSA 变量 s" + def + " 在 BB" + block.getId() + " 中重复定值",
                            method.getDefiningClass(), method.getSignature(), null, null);
                }
                for (int useVar : ssaForm.getInstructionUseSsaVars(block.getId(), i)) {
                    Integer defBlock = ssaForm.getSsaVarDefBlock().get(useVar);
                    if (defBlock == null || !domTree.dominates(defBlock, block.getId())) {
                        valid = false;
                        diagnostics.error("SSA", "SSA_DOM_VIOLATION",
                                "SSA 变量 s" + useVar + " 在 BB" + block.getId() + " 被使用，但定值块 BB" + defBlock + " 不支配该块",
                                method.getDefiningClass(), method.getSignature(), null, null);
                    }
                }
            }
        }
        return valid;
    }
}
