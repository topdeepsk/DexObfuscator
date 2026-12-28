package io.github.topdeepsk.dexobfuscator.verifier;

import io.github.topdeepsk.dexobfuscator.analysis.exception.ExceptionAnalyzer;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

/**
 * 异常表与 move-exception 首指令静态验证器。
 */
public final class ExceptionVerifier {

    private ExceptionVerifier() {
    }

    public static boolean verify(MethodIR method, DiagnosticCollector diagnostics) {
        ExceptionAnalyzer.ExceptionAnalysisResult res = ExceptionAnalyzer.analyze(method);
        for (String issue : res.getStructuralIssues()) {
            diagnostics.error("验证", "VER_EXCEPTION", issue, method.getDefiningClass(), method.getSignature(), null, null);
        }
        return res.isValid();
    }
}
