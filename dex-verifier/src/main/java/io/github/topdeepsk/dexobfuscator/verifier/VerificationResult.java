package io.github.topdeepsk.dexobfuscator.verifier;

import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticSeverity;

/**
 * 静态验证结果对象，明确区分自研静态验证结论与 Android ART 真机校验状态。
 */
public final class VerificationResult {

    private final boolean staticVerificationPassed;
    private final boolean artRuntimeVerified;
    private final int checkedClassCount;
    private final int checkedMethodCount;
    private final DiagnosticCollector diagnostics;

    public VerificationResult(
            boolean staticVerificationPassed,
            int checkedClassCount,
            int checkedMethodCount,
            DiagnosticCollector diagnostics
    ) {
        this.staticVerificationPassed = staticVerificationPassed;
        this.artRuntimeVerified = false;
        this.checkedClassCount = checkedClassCount;
        this.checkedMethodCount = checkedMethodCount;
        this.diagnostics = diagnostics;
    }

    public boolean isStaticVerificationPassed() {
        return staticVerificationPassed && !diagnostics.hasErrors();
    }

    /**
     * 明确标识当前结果仅代表静态验证，绝不冒充 Android ART 真机验证通过。
     */
    public boolean isArtRuntimeVerified() {
        return artRuntimeVerified;
    }

    public int getCheckedClassCount() {
        return checkedClassCount;
    }

    public int getCheckedMethodCount() {
        return checkedMethodCount;
    }

    public DiagnosticCollector getDiagnostics() {
        return diagnostics;
    }

    public String formatChineseSummary() {
        return String.format(
                "静态验证结论：%s（已检查 %d 个类、%d 个方法，错误 %d 条，警告 %d 条）；ART 真机校验状态：未执行（需在真实 Android 设备/模拟器使用 scripts/verify-dex.ps1 复核）",
                isStaticVerificationPassed() ? "通过" : "失败",
                checkedClassCount,
                checkedMethodCount,
                diagnostics.countBySeverity(DiagnosticSeverity.ERROR) + diagnostics.countBySeverity(DiagnosticSeverity.FATAL),
                diagnostics.countBySeverity(DiagnosticSeverity.WARNING)
        );
    }
}
