package io.github.topdeepsk.dexobfuscator.verifier;

import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalyzer;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

/**
 * 方法级 IR 综合静态验证器（串联全部 9 项方法级校验），同时供 PassManager 沙箱回滚实时调用。
 */
public final class IRVerifier {

    private IRVerifier() {
    }

    /**
     * 对单个 MethodIR 执行完整静态不变量验证。
     *
     * @param method       目标方法 IR
     * @param typeAnalyzer 类型分析器（可空）
     * @param diagnostics  诊断收集器
     * @return 全部通过返回 true
     */
    public static boolean verifyMethod(MethodIR method, TypeAnalyzer typeAnalyzer, DiagnosticCollector diagnostics) {
        if (!method.hasImplementation()) {
            return true;
        }
        boolean ok = true;
        ok &= InstructionVerifier.verify(method, diagnostics);
        ok &= ControlFlowVerifier.verify(method, diagnostics);
        ok &= RegisterVerifier.verify(method, diagnostics);
        ok &= ReferenceVerifier.verify(method, diagnostics);
        ok &= InvokeVerifier.verify(method, diagnostics);
        ok &= ExceptionVerifier.verify(method, diagnostics);
        ok &= MonitorVerifier.verify(method, diagnostics);
        ok &= ConstructorVerifier.verify(method, diagnostics);
        ok &= TypeVerifier.verify(method, typeAnalyzer, diagnostics);
        return ok;
    }
}
