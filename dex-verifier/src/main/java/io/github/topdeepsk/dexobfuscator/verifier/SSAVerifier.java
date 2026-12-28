package io.github.topdeepsk.dexobfuscator.verifier;

import io.github.topdeepsk.dexobfuscator.analysis.ssa.SSAConstructor;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.SSAForm;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.SSAValidator;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

/**
 * SSA 形式静态验证器，独立核验 Phi 节点完整性、单赋值约束与支配性约束。
 */
public final class SSAVerifier {

    private SSAVerifier() {
    }

    public static boolean verify(SSAForm ssaForm, DiagnosticCollector diagnostics) {
        return SSAValidator.validate(ssaForm, diagnostics);
    }

    public static boolean verifyMethod(MethodIR method, DiagnosticCollector diagnostics) {
        if (!method.hasImplementation()) {
            return true;
        }
        SSAForm ssa = SSAConstructor.construct(method);
        return SSAValidator.validate(ssa, diagnostics);
    }
}
