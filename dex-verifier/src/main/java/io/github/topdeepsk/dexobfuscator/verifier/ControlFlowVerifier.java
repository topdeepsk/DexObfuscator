package io.github.topdeepsk.dexobfuscator.verifier;

import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.cfg.CFGValidator;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;

import java.util.List;

/**
 * 控制流结构静态验证器：校验 CFG 合法性、方法末尾非越界直落以及分支/switch 目标存在性。
 */
public final class ControlFlowVerifier {

    private ControlFlowVerifier() {
    }

    public static boolean verify(MethodIR method, DiagnosticCollector diagnostics) {
        if (!method.hasImplementation()) {
            return true;
        }
        boolean ok = CFGValidator.validate(method, diagnostics);
        List<BasicBlock> blocks = method.getBasicBlocks();
        BasicBlock lastBlock = blocks.get(blocks.size() - 1);
        InstructionIR lastInstr = lastBlock.getLastInstruction();
        if (lastInstr != null && lastBlock.isReachable()) {
            InstructionCategory cat = lastInstr.getOpcodeInfo().getCategory();
            if (cat != InstructionCategory.RETURN && cat != InstructionCategory.THROW && cat != InstructionCategory.GOTO) {
                ok = false;
                diagnostics.error("验证", "VER_FALLOFF_END",
                        "最后一个可达基本块 BB" + lastBlock.getId() + " 未以 return/throw/goto 结束，存在越界直落风险",
                        method.getDefiningClass(), method.getSignature(), lastInstr.getOriginalCodeOffset(), lastInstr.toReadableString());
            }
        }
        return ok;
    }
}
