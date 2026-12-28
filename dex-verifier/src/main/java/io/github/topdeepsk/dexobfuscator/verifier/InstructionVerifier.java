package io.github.topdeepsk.dexobfuscator.verifier;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;

/**
 * 指令级静态验证器：校验 Opcode 合法性、Payload 隔离、FusedInvoke 完整性与操作数完备性。
 */
public final class InstructionVerifier {

    private InstructionVerifier() {
    }

    public static boolean verify(MethodIR method, DiagnosticCollector diagnostics) {
        boolean ok = true;
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                Opcode op = instr.getOpcode();
                if (op == null) {
                    ok = false;
                    diagnostics.error("验证", "VER_NULL_OPCODE", "发现空 Opcode 指令",
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                    continue;
                }
                InstructionCategory cat = instr.getOpcodeInfo().getCategory();
                if (cat == InstructionCategory.PAYLOAD) {
                    ok = false;
                    diagnostics.error("验证", "VER_PAYLOAD_IN_CODE", "Payload 伪指令混入可执行基本块 BB" + block.getId(),
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), op.name);
                }
                if (cat == InstructionCategory.MOVE_RESULT) {
                    ok = false;
                    diagnostics.error("验证", "VER_BARE_MOVE_RESULT", "发现未受 FusedInvoke 保护的独立 move-result 指令",
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), op.name);
                }
                if (op == Opcode.FILL_ARRAY_DATA && instr.getArrayPayload() == null) {
                    ok = false;
                    diagnostics.error("验证", "VER_MISSING_ARRAY_PAYLOAD", "fill-array-data 缺少绑定的数组 Payload 数据",
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                }
                if ((op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO || op == Opcode.CONST_CLASS
                        || op == Opcode.NEW_INSTANCE || op == Opcode.NEW_ARRAY || op == Opcode.CHECK_CAST)
                        && instr.getReference() == null) {
                    ok = false;
                    diagnostics.error("验证", "VER_MISSING_REF", "引用型指令缺少符号引用：" + op.name,
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                }
            }
        }
        return ok;
    }
}
