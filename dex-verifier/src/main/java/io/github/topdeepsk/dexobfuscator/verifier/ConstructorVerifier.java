package io.github.topdeepsk.dexobfuscator.verifier;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

/**
 * 构造方法 &lt;init&gt; 静态验证器：校验非 Object 构造方法存在对 super.&lt;init&gt; 或 this.&lt;init&gt; 的初始化调用。
 */
public final class ConstructorVerifier {

    private ConstructorVerifier() {
    }

    public static boolean verify(MethodIR method, DiagnosticCollector diagnostics) {
        if (!method.isConstructor() || !method.hasImplementation()) {
            return true;
        }
        if ("Ljava/lang/Object;".equals(method.getDefiningClass())) {
            return true;
        }
        int thisReg = method.getParameterRegisters().isEmpty() ? -1 : method.getParameterRegisters().get(0);
        boolean foundInitCall = false;
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                if ((instr.getOpcode() == Opcode.INVOKE_DIRECT || instr.getOpcode() == Opcode.INVOKE_DIRECT_RANGE)
                        && instr.getReference() instanceof MethodReference mr
                        && "<init>".equals(mr.getName())) {
                    int receiver = instr.isRange() ? instr.getRangeStart()
                            : (instr.getRegisters().isEmpty() ? -1 : instr.getRegisters().get(0));
                    if (receiver == thisReg) {
                        foundInitCall = true;
                        break;
                    }
                }
            }
            if (foundInitCall) break;
        }
        if (!foundInitCall) {
            diagnostics.error("验证", "VER_CTOR_NO_SUPER_INIT",
                    "构造方法 <init> 未发现对 this 的 super.<init> 或 this.<init> 初始化调用",
                    method.getDefiningClass(), method.getSignature(), null, null);
            return false;
        }
        return true;
    }
}
