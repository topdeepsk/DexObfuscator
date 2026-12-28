package io.github.topdeepsk.dexobfuscator.verifier;

import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalyzer;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

/**
 * 方法级验证门面（结合 IRVerifier 与可选 SSAVerifier）。
 */
public final class MethodVerifier {

    private MethodVerifier() {
    }

    public static boolean verify(
            MethodIR method,
            TypeAnalyzer typeAnalyzer,
            boolean checkSsa,
            DiagnosticCollector diagnostics
    ) {
        boolean ok = IRVerifier.verifyMethod(method, typeAnalyzer, diagnostics);
        if (ok && checkSsa && method.hasImplementation()) {
            ok &= SSAVerifier.verifyMethod(method, diagnostics);
        }
        return ok;
    }
}
