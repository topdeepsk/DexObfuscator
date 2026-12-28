package io.github.topdeepsk.dexobfuscator.verifier;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeEnvironment;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;

/**
 * 类型不变量静态验证器：基于 CFG 不动点类型分析检查寄存器冲突（CONFLICT）、
 * 非法引用解引用、宽寄存器拆散及基本类型误用。
 */
public final class TypeVerifier {

    private TypeVerifier() {
    }

    public static boolean verify(MethodIR method, TypeAnalyzer typeAnalyzer, DiagnosticCollector diagnostics) {
        if (!method.hasImplementation()) {
            return true;
        }
        TypeAnalyzer analyzer = typeAnalyzer != null ? typeAnalyzer : new TypeAnalyzer(null);
        TypeAnalysisResult result = analyzer.analyzeOnIR(method);
        boolean ok = true;

        for (BasicBlock block : method.getBasicBlocks()) {
            if (!block.isReachable()) {
                continue;
            }
            for (int i = 0; i < block.getInstructions().size(); i++) {
                InstructionIR instr = block.getInstructions().get(i);
                TypeEnvironment pre = result.getPreInstructionTypes(block.getId(), i);
                if (pre == null) {
                    continue;
                }
                for (RegisterAccess acc : instr.getRegisterAccesses()) {
                    if (!acc.isRead()) {
                        continue;
                    }
                    TypeState st = pre.get(acc.getRegister());
                    if (st.isConflict()) {
                        ok = false;
                        diagnostics.error("验证", "VER_TYPE_CONFLICT",
                                "在 BB" + block.getId() + " 指令处读取了类型冲突的寄存器 v" + acc.getRegister(),
                                method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), instr.toReadableString());
                    }
                    if (acc.isWide() && st.getKind() != TypeState.Kind.UNKNOWN && !st.isWideLow()) {
                        ok = false;
                        diagnostics.error("验证", "VER_WIDE_TYPE_MISMATCH",
                                "宽指令读取了非宽类型寄存器 v" + acc.getRegister() + "（当前类型：" + st + "）",
                                method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), instr.toReadableString());
                    }
                    Opcode op = instr.getOpcode();
                    if ((op == Opcode.THROW || op == Opcode.MONITOR_ENTER || op == Opcode.MONITOR_EXIT)
                            && st.getKind() != TypeState.Kind.UNKNOWN && !st.isReferenceLike()) {
                        ok = false;
                        diagnostics.error("验证", "VER_NON_REF_USE",
                                op.name + " 指令操作数 v" + acc.getRegister() + " 必须为引用类型，当前为：" + st,
                                method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), instr.toReadableString());
                    }
                }
            }
        }
        return ok;
    }
}
