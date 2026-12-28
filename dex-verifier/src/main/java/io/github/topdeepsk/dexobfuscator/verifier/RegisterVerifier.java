package io.github.topdeepsk.dexobfuscator.verifier;

import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;

import java.util.List;

/**
 * 寄存器不变量静态验证器：校验寄存器边界、参数末尾对齐与宽寄存器配对边界。
 */
public final class RegisterVerifier {

    private RegisterVerifier() {
    }

    public static boolean verify(MethodIR method, DiagnosticCollector diagnostics) {
        if (!method.hasImplementation()) {
            return true;
        }
        boolean ok = true;
        int regSpace = method.getTotalVirtualRegisterSpace();
        if (regSpace < method.getParameterRegisterCount()) {
            ok = false;
            diagnostics.error("验证", "VER_REG_TOO_SMALL",
                    "寄存器总数 (" + regSpace + ") 小于参数占用寄存器数 (" + method.getParameterRegisterCount() + ")",
                    method.getDefiningClass(), method.getSignature(), null, null);
        }

        // 若尚未分配额外虚拟寄存器，校验参数严格末尾对齐
        if (method.getNextVirtualRegisterId() <= method.getRegisterCount()) {
            List<Integer> params = method.getParameterRegisters();
            int expectedStart = method.getRegisterCount() - method.getParameterRegisterCount();
            for (int i = 0; i < params.size(); i++) {
                if (params.get(i) != expectedStart + i) {
                    ok = false;
                    diagnostics.error("验证", "VER_PARAM_TAIL",
                            "参数寄存器 p" + i + " 未严格位于帧末尾（期望 v" + (expectedStart + i) + "，实际 v" + params.get(i) + "）",
                            method.getDefiningClass(), method.getSignature(), null, null);
                }
            }
        }

        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                for (RegisterAccess acc : instr.getRegisterAccesses()) {
                    int r = acc.getRegister();
                    if (r < 0 || r >= regSpace) {
                        ok = false;
                        diagnostics.error("验证", "VER_REG_OOB",
                                "寄存器编号 v" + r + " 超出有效范围 [0, " + (regSpace - 1) + "]",
                                method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), instr.toReadableString());
                    }
                    if (acc.isWide() && (r + 1 >= regSpace)) {
                        ok = false;
                        diagnostics.error("验证", "VER_WIDE_PAIR_OOB",
                                "宽寄存器对 (v" + r + ", v" + (r + 1) + ") 的高半槽超出寄存器帧边界",
                                method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), instr.toReadableString());
                    }
                }
            }
        }
        return ok;
    }
}
