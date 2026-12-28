package io.github.topdeepsk.dexobfuscator.transform.framework;

import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalyzer;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

/**
 * 方法级沙箱验证函数式接口，用于在不引入 dex-transform -> dex-verifier 循环依赖的前提下，
 * 由 dex-cli 或 dex-tests 注入 IRVerifier::verifyMethod 执行全量静态不变量校验。
 */
@FunctionalInterface
public interface MethodSandboxValidator {

    /**
     * 校验单个方法 IR 是否满足全部 Dalvik 静态不变量。
     *
     * @param method       目标方法 IR
     * @param typeAnalyzer 类型分析器（可空）
     * @param diagnostics  诊断收集器
     * @return 校验通过返回 true，失败返回 false
     */
    boolean validate(MethodIR method, TypeAnalyzer typeAnalyzer, DiagnosticCollector diagnostics);
}
