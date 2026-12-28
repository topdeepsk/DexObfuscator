package io.github.topdeepsk.dexobfuscator.verifier;

import io.github.topdeepsk.dexobfuscator.analysis.monitor.MonitorAnalyzer;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

/**
 * 同步锁 monitor-enter / monitor-exit 配对平衡性静态验证器。
 */
public final class MonitorVerifier {

    private MonitorVerifier() {
    }

    public static boolean verify(MethodIR method, DiagnosticCollector diagnostics) {
        MonitorAnalyzer.MonitorAnalysisResult res = MonitorAnalyzer.analyze(method);
        for (String issue : res.getIssues()) {
            diagnostics.error("验证", "VER_MONITOR", issue, method.getDefiningClass(), method.getSignature(), null, null);
        }
        return res.isBalanced();
    }
}
