package io.github.topdeepsk.dexobfuscator.verifier;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.FusedInvoke;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;

import java.util.ArrayList;
import java.util.List;

/**
 * 方法调用与 FusedInvoke 静态验证器：校验实参寄存器个数与被调方法签名一致，
 * 并校验绑定 move-result* 与返回值类型严格匹配。
 */
public final class InvokeVerifier {

    private InvokeVerifier() {
    }

    public static boolean verify(MethodIR method, DiagnosticCollector diagnostics) {
        boolean ok = true;
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                if (instr.getOpcodeInfo().getCategory() != InstructionCategory.INVOKE) {
                    continue;
                }
                Opcode op = instr.getOpcode();
                if (op == Opcode.INVOKE_CUSTOM || op == Opcode.INVOKE_CUSTOM_RANGE) {
                    continue;
                }
                if (!(instr.getReference() instanceof MethodReference mr)) {
                    ok = false;
                    diagnostics.error("验证", "VER_INVOKE_NO_REF", "invoke 指令缺少 MethodReference：" + op.name,
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                    continue;
                }
                boolean isStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE;
                List<String> params = new ArrayList<>();
                for (CharSequence cs : mr.getParameterTypes()) {
                    params.add(cs.toString());
                }
                int expectedArgs = DexTypeUtils.calculateParameterRegisterCount(isStatic, params);
                int actualArgs = instr.isRange() ? instr.getRangeCount() : instr.getRegisters().size();
                if (op != Opcode.INVOKE_POLYMORPHIC && op != Opcode.INVOKE_POLYMORPHIC_RANGE && actualArgs != expectedArgs) {
                    ok = false;
                    diagnostics.error("验证", "VER_INVOKE_ARG_COUNT",
                            "调用指令实参寄存器数 (" + actualArgs + ") 与目标方法签名需求 (" + expectedArgs + ") 不一致：" + mr,
                            method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), instr.toReadableString());
                }
                if (instr.hasFusedMoveResult()) {
                    FusedInvoke fused = instr.getFusedMoveResult();
                    String ret = mr.getReturnType();
                    if ("V".equals(ret)) {
                        ok = false;
                        diagnostics.error("验证", "VER_VOID_MOVE_RESULT",
                                "void 返回值方法后违规绑定了 " + fused.getMoveResultOpcode().name,
                                method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                    } else if (DexTypeUtils.isWideType(ret) && fused.getMoveResultOpcode() != Opcode.MOVE_RESULT_WIDE) {
                        ok = false;
                        diagnostics.error("验证", "VER_WIDE_MOVE_RESULT",
                                "宽返回值 (" + ret + ") 必须使用 move-result-wide，实际为 " + fused.getMoveResultOpcode().name,
                                method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                    } else if (DexTypeUtils.isReferenceType(ret) && fused.getMoveResultOpcode() != Opcode.MOVE_RESULT_OBJECT) {
                        ok = false;
                        diagnostics.error("验证", "VER_OBJ_MOVE_RESULT",
                                "引用返回值 (" + ret + ") 必须使用 move-result-object，实际为 " + fused.getMoveResultOpcode().name,
                                method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                    }
                }
            }
        }
        return ok;
    }
}
