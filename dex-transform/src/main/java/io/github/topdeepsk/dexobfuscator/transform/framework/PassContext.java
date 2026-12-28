package io.github.topdeepsk.dexobfuscator.transform.framework;

import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.frontend.DexClassInfo;
import io.github.topdeepsk.dexobfuscator.frontend.DexMethodInfo;
import io.github.topdeepsk.dexobfuscator.frontend.ScopeFilter;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.transform.synth.SyntheticInjector;

/**
 * Pass 执行上下文，贯穿配置、应用 IR、作用域过滤、确定性随机源、诊断收集器、分析缓存与合成注入器。
 */
public final class PassContext {

    private final ObfuscationConfig config;
    private final ApplicationIR application;
    private final ScopeFilter scopeFilter;
    private final DeterministicRandom rootRandom;
    private final DiagnosticCollector diagnostics;
    private final AnalysisManager analysisManager;
    private final SyntheticInjector syntheticInjector;
    private boolean syntheticSelfObfuscationMode;

    public PassContext(
            ObfuscationConfig config,
            ApplicationIR application,
            DiagnosticCollector diagnostics
    ) {
        this.config = config == null ? ObfuscationConfig.defaultConfig() : config;
        this.application = application;
        this.scopeFilter = new ScopeFilter(this.config.getFilter());
        this.rootRandom = new DeterministicRandom(this.config.getSeed());
        this.diagnostics = diagnostics == null ? new DiagnosticCollector() : diagnostics;
        this.analysisManager = new AnalysisManager(application);
        this.syntheticInjector = new SyntheticInjector(application, this.config, this.rootRandom.derive("synthetic"));
    }

    public ObfuscationConfig getConfig() {
        return config;
    }

    public ApplicationIR getApplication() {
        return application;
    }

    public ScopeFilter getScopeFilter() {
        return scopeFilter;
    }

    public DeterministicRandom getRootRandom() {
        return rootRandom;
    }

    /**
     * 为指定 Pass 与作用域键派生独立确定性随机源。
     */
    public DeterministicRandom deriveRandom(String passName, String scopeKey) {
        return rootRandom.derive(passName + "::" + scopeKey);
    }

    public DiagnosticCollector getDiagnostics() {
        return diagnostics;
    }

    public AnalysisManager getAnalysisManager() {
        return analysisManager;
    }

    public SyntheticInjector getSyntheticInjector() {
        return syntheticInjector;
    }

    public boolean isSyntheticSelfObfuscationMode() {
        return syntheticSelfObfuscationMode;
    }

    public void setSyntheticSelfObfuscationMode(boolean syntheticSelfObfuscationMode) {
        this.syntheticSelfObfuscationMode = syntheticSelfObfuscationMode;
    }

    /**
     * 判断指定 ClassIR 是否允许参与混淆变换（自动排除合成辅助类及被 ScopeFilter 过滤的类）。
     */
    public boolean shouldProcessClass(ClassIR classIR) {
        if (classIR == null || classIR.isSynthetic()) {
            return false;
        }
        if (application.getSourceApplication() != null) {
            DexClassInfo info = application.getSourceApplication().findClass(classIR.getType());
            if (info != null) {
                return scopeFilter.shouldProcessClass(info);
            }
        }
        return true;
    }

    /**
     * 判断指定 MethodIR 是否允许参与混淆变换。
     */
    public boolean shouldProcessMethod(ClassIR classIR, MethodIR methodIR) {
        if (!shouldProcessClass(classIR) || methodIR == null || !methodIR.hasImplementation()
                || methodIR.isAbstract() || methodIR.isNative()) {
            return false;
        }
        if (application.getSourceApplication() != null) {
            DexClassInfo clsInfo = application.getSourceApplication().findClass(classIR.getType());
            if (clsInfo != null) {
                for (DexMethodInfo mInfo : clsInfo.getAllMethods()) {
                    if (mInfo.getSignature().equals(methodIR.getSignature())) {
                        return scopeFilter.shouldProcessMethod(clsInfo, mInfo);
                    }
                }
            }
        }
        return true;
    }
}
