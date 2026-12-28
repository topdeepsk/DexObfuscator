package io.github.topdeepsk.dexobfuscator.transform.framework;

import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.core.util.ChineseLogger;
import io.github.topdeepsk.dexobfuscator.ir.cfg.CFGValidator;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * 统一混淆 Pass 调度器：
 * 1. 按注册依赖顺序调度 ApplicationPass / ClassPass / MethodPass；
 * 2. 对所有 MethodPass 强制执行方法级深拷贝（MethodIR.deepCopy()）沙箱隔离；
 * 3. 每次方法变换完成后立即调用注入的 MethodSandboxValidator（如 IRVerifier::verifyMethod）与内置 CFGValidator 兜底校验，
 *    校验失败或发生未预期异常时自动回滚至变换前的合法版本，并记录详细简体中文诊断。
 */
public final class PassManager {

    private static final ChineseLogger LOG = ChineseLogger.of(PassManager.class);

    private static final Set<String> SYNTHETIC_SELF_OBF_PASSES = Set.of(
            "data-flow-obfuscation",
            "mba-obfuscation",
            "instruction-substitution",
            "opaque-predicate",
            "control-flow-flattening",
            "exception-control-flow",
            "register-obfuscation"
    );

    private final List<Pass> passes = new ArrayList<>();
    private final MethodSandboxValidator sandboxValidator;

    /**
     * 使用默认兜底校验器（CFGValidator）构造调度器。
     */
    public PassManager() {
        this((method, typeAnalyzer, diagnostics) -> CFGValidator.validate(method, diagnostics));
    }

    /**
     * 使用外部注入的强验证器（如 IRVerifier::verifyMethod）构造调度器。
     *
     * @param sandboxValidator 方法级沙箱验证器（不可空）
     */
    public PassManager(MethodSandboxValidator sandboxValidator) {
        this.sandboxValidator = Objects.requireNonNull(sandboxValidator, "方法级沙箱验证器不能为空");
    }

    public PassManager addPass(Pass pass) {
        passes.add(Objects.requireNonNull(pass, "Pass 实例不能为空"));
        return this;
    }

    public List<Pass> getPasses() {
        return Collections.unmodifiableList(passes);
    }

    /**
     * 按顺序执行全部已注册且启用的 Pass，并返回逐项统计信息列表。
     *
     * @param context 执行上下文
     * @return 各 Pass 的执行统计列表
     */
    public List<PassStatistics> runAll(PassContext context) {
        List<PassStatistics> allStats = new ArrayList<>();
        ApplicationIR app = context.getApplication();

        for (Pass pass : passes) {
            PassStatistics stats = new PassStatistics(pass.getName());
            long startNs = System.nanoTime();
            if (!pass.isEnabled(context.getConfig())) {
                LOG.debug("跳过未启用的 Pass：{}", pass.getName());
                stats.setElapsedMillis(0L);
                allStats.add(stats);
                continue;
            }

            LOG.info("开始执行混淆 Pass：{}（{}）", pass.getName(), pass.getDescription());
            if (pass instanceof ApplicationPass appPass) {
                runApplicationPass(appPass, app, context, stats);
            } else if (pass instanceof ClassPass classPass) {
                runClassPass(classPass, app, context, stats);
            } else if (pass instanceof MethodPass methodPass) {
                runMethodPass(methodPass, app, context, stats);
            }

            long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
            stats.setElapsedMillis(elapsedMs);
            LOG.info("{}", stats.formatChineseSummary());
            allStats.add(stats);
            context.getAnalysisManager().clearMethodCaches();
        }
        context.getSyntheticInjector().finalizeSyntheticPayloads();
        runSyntheticSelfObfuscation(app, context, allStats);
        return allStats;
    }

    /**
     * 第二阶段：对已注入的合成辅助类执行全套 7 大语义保持自混淆（数据流/MBA/指令替换/不透明谓词/控制流平坦化/异常控制流/寄存器混淆）。
     * 自动跳过基础设施类（异常信号类、不透明状态类、状态池类）与 &lt;init&gt;/&lt;clinit&gt; 防止类初始化死锁或递归自抛。
     */
    private void runSyntheticSelfObfuscation(
            ApplicationIR app,
            PassContext context,
            List<PassStatistics> allStats
    ) {
        List<ClassIR> targetSyntheticClasses = new ArrayList<>();
        for (ClassIR cls : app.getClasses()) {
            if (cls.isSynthetic()
                    && !context.getSyntheticInjector().isSyntheticInfrastructureClass(cls.getType())) {
                targetSyntheticClasses.add(cls);
            }
        }
        if (targetSyntheticClasses.isEmpty()) {
            return;
        }

        context.setSyntheticSelfObfuscationMode(true);
        try {
            for (Pass pass : passes) {
                if (!(pass instanceof MethodPass methodPass)
                        || !SYNTHETIC_SELF_OBF_PASSES.contains(pass.getName())
                        || !pass.isEnabled(context.getConfig())) {
                    continue;
                }
                PassStatistics stats = new PassStatistics(pass.getName() + "[synth]");
                long startNs = System.nanoTime();
                LOG.info("开始执行合成类自混淆 Pass：{}（覆盖 {} 个合成类）",
                        pass.getName(), targetSyntheticClasses.size());
                runMethodPassOnSyntheticClasses(methodPass, targetSyntheticClasses, context, stats);
                long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
                stats.setElapsedMillis(elapsedMs);
                LOG.info("{}", stats.formatChineseSummary());
                allStats.add(stats);
                context.getAnalysisManager().clearMethodCaches();
            }
        } finally {
            context.setSyntheticSelfObfuscationMode(false);
        }
    }

    private void runMethodPassOnSyntheticClasses(
            MethodPass pass,
            List<ClassIR> syntheticClasses,
            PassContext context,
            PassStatistics stats
    ) {
        for (ClassIR cls : syntheticClasses) {
            stats.incrementVisitedClasses();
            for (int i = 0; i < cls.getMethods().size(); i++) {
                MethodIR original = cls.getMethods().get(i);
                stats.incrementVisitedMethods();
                if (!original.hasImplementation() || original.isAbstract()
                        || original.isNative() || original.isConstructor()) {
                    stats.incrementSkippedMethods();
                    continue;
                }
                MethodIR sandboxCopy = original.deepCopy();
                try {
                    PassResult result = pass.runOnMethod(cls, sandboxCopy, context);
                    if (result == null || !result.isModified()) {
                        stats.incrementSkippedMethods();
                        continue;
                    }
                    sandboxCopy.canonicalizeRegisterLayout();
                    sandboxCopy.invalidateCfg();
                    DiagnosticCollector checkDiag = new DiagnosticCollector();
                    if (validateInSandbox(sandboxCopy, context, checkDiag)) {
                        cls.replaceMethod(i, sandboxCopy);
                        stats.incrementModifiedMethods();
                        stats.addTransformations(result.getTransformationCount());
                        context.getAnalysisManager().invalidateMethod(sandboxCopy, result.getPreservedAnalyses());
                    } else {
                        stats.incrementRolledBackMethods();
                        LOG.warn("合成方法 {} 在自混淆 Pass[{}] 校验失败，已回滚：{}",
                                original.getSignature(), pass.getName(), checkDiag.formatErrorLog());
                    }
                } catch (Exception ex) {
                    stats.incrementRolledBackMethods();
                    LOG.warn("合成方法 {} 执行自混淆 Pass[{}] 发生异常并回滚：{}",
                            original.getSignature(), pass.getName(), ex.getMessage());
                }
            }
            context.getAnalysisManager().clearMethodCaches();
        }
    }

    private void runApplicationPass(
            ApplicationPass pass,
            ApplicationIR app,
            PassContext context,
            PassStatistics stats
    ) {
        stats.incrementVisitedClasses();
        try {
            PassResult result = pass.runOnApplication(app, context);
            if (result != null && result.isModified()) {
                stats.incrementModifiedMethods();
                stats.addTransformations(result.getTransformationCount());
                context.getAnalysisManager().invalidateAll(result.getPreservedAnalyses());
            }
        } catch (Exception ex) {
            context.getDiagnostics().warning(
                    "变换",
                    "PASS_APP_EXCEPTION",
                    "应用级 Pass[" + pass.getName() + "] 执行异常并已跳过：" + ex.getMessage(),
                    null,
                    null
            );
            LOG.warn("应用级 Pass[{}] 执行异常：{}", pass.getName(), ex.getMessage());
        }
    }

    private void runClassPass(
            ClassPass pass,
            ApplicationIR app,
            PassContext context,
            PassStatistics stats
    ) {
        List<ClassIR> snapshotClasses = new ArrayList<>(app.getClasses());
        for (ClassIR cls : snapshotClasses) {
            if (!context.shouldProcessClass(cls)) {
                continue;
            }
            stats.incrementVisitedClasses();
            // 保存方法列表快照，验证失败时可安全回滚整个类的方法集合
            List<MethodIR> backupMethods = new ArrayList<>(cls.getMethods().size());
            for (MethodIR m : cls.getMethods()) {
                backupMethods.add(m.deepCopy());
            }
            try {
                PassResult result = pass.runOnClass(cls, context);
                if (result != null && result.isModified()) {
                    DiagnosticCollector checkDiag = new DiagnosticCollector();
                    boolean allValid = true;
                    for (MethodIR m : cls.getMethods()) {
                        if (m.hasImplementation() && !validateInSandbox(m, context, checkDiag)) {
                            allValid = false;
                            break;
                        }
                    }
                    if (allValid) {
                        cls.markModified();
                        stats.incrementModifiedMethods();
                        stats.addTransformations(result.getTransformationCount());
                        context.getAnalysisManager().invalidateAll(result.getPreservedAnalyses());
                    } else {
                        cls.getMethods().clear();
                        cls.getMethods().addAll(backupMethods);
                        stats.incrementRolledBackMethods();
                        context.getDiagnostics().warning(
                                "沙箱回滚",
                                "PASS_CLASS_ROLLBACK",
                                "类级 Pass[" + pass.getName() + "] 产出未通过静态校验，已自动回滚类 " + cls.getType()
                                        + "：" + checkDiag.formatSummary(),
                                cls.getType(),
                                null
                        );
                    }
                }
            } catch (Exception ex) {
                cls.getMethods().clear();
                cls.getMethods().addAll(backupMethods);
                stats.incrementRolledBackMethods();
                context.getDiagnostics().warning(
                        "沙箱回滚",
                        "PASS_CLASS_EXCEPTION",
                        "类级 Pass[" + pass.getName() + "] 执行异常，已自动回滚类 " + cls.getType() + "：" + ex.getMessage(),
                        cls.getType(),
                        null
                );
            }
        }
    }

    private void runMethodPass(
            MethodPass pass,
            ApplicationIR app,
            PassContext context,
            PassStatistics stats
    ) {
        List<ClassIR> snapshotClasses = new ArrayList<>(app.getClasses());
        for (ClassIR cls : snapshotClasses) {
            if (!context.shouldProcessClass(cls)) {
                continue;
            }
            stats.incrementVisitedClasses();
            for (int i = 0; i < cls.getMethods().size(); i++) {
                MethodIR original = cls.getMethods().get(i);
                stats.incrementVisitedMethods();
                if (!context.shouldProcessMethod(cls, original)) {
                    stats.incrementSkippedMethods();
                    continue;
                }

                // 在独立深拷贝沙箱副本上执行 Pass
                MethodIR sandboxCopy = original.deepCopy();
                try {
                    PassResult result = pass.runOnMethod(cls, sandboxCopy, context);
                    if (result == null || !result.isModified()) {
                        stats.incrementSkippedMethods();
                        continue;
                    }

                    // 规范化寄存器布局后立即执行强静态校验 + CFGValidator 兜底校验
                    sandboxCopy.canonicalizeRegisterLayout();
                    sandboxCopy.invalidateCfg();
                    DiagnosticCollector checkDiag = new DiagnosticCollector();
                    if (validateInSandbox(sandboxCopy, context, checkDiag)) {
                        cls.replaceMethod(i, sandboxCopy);
                        stats.incrementModifiedMethods();
                        stats.addTransformations(result.getTransformationCount());
                        context.getAnalysisManager().invalidateMethod(sandboxCopy, result.getPreservedAnalyses());
                    } else {
                        stats.incrementRolledBackMethods();
                        context.getDiagnostics().warning(
                                "沙箱回滚",
                                "PASS_METHOD_ROLLBACK",
                                "方法级 Pass[" + pass.getName() + "] 变换后未通过验证，已回滚至变换前合法版本（"
                                        + checkDiag.formatSummary() + "）",
                                cls.getType(),
                                original.getSignature()
                        );
                        LOG.warn("方法 {} 在 Pass[{}] 校验失败，已自动回滚：{}",
                                original.getSignature(), pass.getName(), checkDiag.formatErrorLog());
                    }
                } catch (Exception ex) {
                    stats.incrementRolledBackMethods();
                    context.getDiagnostics().warning(
                            "沙箱回滚",
                            "PASS_METHOD_EXCEPTION",
                            "方法级 Pass[" + pass.getName() + "] 抛出异常，已回滚至变换前合法版本：" + ex.getMessage(),
                            cls.getType(),
                            original.getSignature()
                    );
                    LOG.warn("方法 {} 执行 Pass[{}] 时发生异常并回滚：{}", original.getSignature(), pass.getName(), ex.getMessage());
                }
            }
        }
    }

    private boolean validateInSandbox(MethodIR method, PassContext context, DiagnosticCollector diagnostics) {
        boolean cfgOk = CFGValidator.validate(method, diagnostics);
        if (!cfgOk) {
            return false;
        }
        return sandboxValidator.validate(method, context.getAnalysisManager().getTypeAnalyzer(), diagnostics)
                && !diagnostics.hasErrors();
    }
}
