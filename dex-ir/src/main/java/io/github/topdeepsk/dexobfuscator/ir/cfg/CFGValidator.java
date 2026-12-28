package io.github.topdeepsk.dexobfuscator.ir.cfg;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.SwitchCaseEntry;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;

import java.util.HashSet;
import java.util.Set;

/**
 * CFG 结构合法性校验器，检查基本块 ID 唯一性、跳转目标存在性、Payload 隔离、
 * 终结指令位置约束以及 move-exception 首指令不变量。
 */
public final class CFGValidator {

    private CFGValidator() {
    }

    /**
     * 校验方法 IR 及其 CFG 的全部结构不变量。
     *
     * @param method      方法 IR
     * @param diagnostics 诊断收集器
     * @return 校验全部通过返回 true
     */
    public static boolean validate(MethodIR method, DiagnosticCollector diagnostics) {
        if (!method.hasImplementation()) {
            return true;
        }
        boolean valid = true;
        Set<Integer> blockIds = new HashSet<>();
        for (BasicBlock block : method.getBasicBlocks()) {
            if (!blockIds.add(block.getId())) {
                valid = false;
                diagnostics.error("IR", "CFG_DUP_BLOCK", "发现重复的基本块 ID：BB" + block.getId(),
                        method.getDefiningClass(), method.getSignature(), null, null);
            }
        }

        Set<Integer> catchHandlerBlockIds = new HashSet<>();
        for (TryRegion tr : method.getTryRegions()) {
            for (int pid : tr.getProtectedBlockIds()) {
                if (!blockIds.contains(pid)) {
                    valid = false;
                    diagnostics.error("IR", "CFG_TRY_BLOCK_MISSING", "TryRegion 引用了不存在的受保护基本块：BB" + pid,
                            method.getDefiningClass(), method.getSignature(), null, null);
                }
            }
            for (CatchHandler ch : tr.getHandlers()) {
                catchHandlerBlockIds.add(ch.getHandlerBlockId());
                if (!blockIds.contains(ch.getHandlerBlockId())) {
                    valid = false;
                    diagnostics.error("IR", "CFG_HANDLER_MISSING", "CatchHandler 指向不存在的基本块：BB" + ch.getHandlerBlockId(),
                            method.getDefiningClass(), method.getSignature(), null, null);
                }
            }
        }

        for (BasicBlock block : method.getBasicBlocks()) {
            int size = block.getInstructions().size();
            for (int i = 0; i < size; i++) {
                InstructionIR instr = block.getInstructions().get(i);
                InstructionCategory cat = instr.getOpcodeInfo().getCategory();

                if (cat == InstructionCategory.PAYLOAD) {
                    valid = false;
                    diagnostics.error("IR", "CFG_PAYLOAD_IN_BLOCK", "Payload 数据伪指令违规混入可执行基本块 BB" + block.getId(),
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), instr.getOpcode().name);
                }
                if (instr.getOpcode() == Opcode.MOVE_EXCEPTION && i != 0) {
                    valid = false;
                    diagnostics.error("IR", "CFG_MOVE_EXC_POS", "move-exception 必须位于 catch 入口基本块首条指令位置，当前位于 BB" + block.getId() + " 下标 " + i,
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                }
                if (instr.getOpcode() == Opcode.MOVE_EXCEPTION && !catchHandlerBlockIds.contains(block.getId()) && !block.isCatchHandler()) {
                    valid = false;
                    diagnostics.error("IR", "CFG_MOVE_EXC_NON_CATCH", "move-exception 出现在非异常处理入口块 BB" + block.getId(),
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                }
                if (cat == InstructionCategory.MOVE_RESULT) {
                    valid = false;
                    diagnostics.error("IR", "CFG_UNFUSED_MOVE_RESULT", "发现未与 invoke-* 绑定的裸 move-result 指令于 BB" + block.getId(),
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), instr.getOpcode().name);
                }
                if (instr.getOpcodeInfo().getEffect().isTerminator() && i != size - 1) {
                    valid = false;
                    diagnostics.error("IR", "CFG_MID_TERMINATOR", "终结指令 " + instr.getOpcode().name + " 出现在基本块 BB" + block.getId() + " 中间位置",
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                }
                if ((cat == InstructionCategory.GOTO || cat == InstructionCategory.CONDITIONAL_BRANCH)
                        && !blockIds.contains(instr.getBranchTargetBlockId())) {
                    valid = false;
                    diagnostics.error("IR", "CFG_BAD_BRANCH_TARGET", "分支指令指向无效目标基本块：BB" + instr.getBranchTargetBlockId(),
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), instr.toReadableString());
                }
                if (cat == InstructionCategory.SWITCH) {
                    for (SwitchCaseEntry sc : instr.getSwitchCases()) {
                        if (!blockIds.contains(sc.getTargetBlockId())) {
                            valid = false;
                            diagnostics.error("IR", "CFG_BAD_SWITCH_TARGET", "switch case " + sc.getKey() + " 指向无效基本块：BB" + sc.getTargetBlockId(),
                                    method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                        }
                    }
                }
            }
        }
        return valid;
    }
}
