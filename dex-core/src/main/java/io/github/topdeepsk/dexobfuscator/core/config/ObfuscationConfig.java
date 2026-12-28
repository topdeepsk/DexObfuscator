package io.github.topdeepsk.dexobfuscator.core.config;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 不可变混淆总配置对象，涵盖输入输出路径、API 兼容选项、范围过滤、分析开关、
 * 9 大混淆 Pass 参数、MultiDex 容量阈值及报告输出配置。
 */
public final class ObfuscationConfig {

    /** 方法调用混淆模式枚举 */
    public enum CallObfuscationMode {
        /** 跳板分发模式（Android API 21+ 通用） */
        TRAMPOLINE,
        /** 加密反射代理模式（带缓存） */
        REFLECTION_PROXY,
        /** invoke-custom 引导调用模式（仅 minSdk >= 26） */
        INVOKE_CUSTOM
    }

    /** 寄存器分配模式枚举 */
    public enum RegisterAllocationMode {
        /** 保留原有寄存器布局，仅对新增临时寄存器做紧凑扩展 */
        PRESERVE_LAYOUT,
        /** 使用 Linear Scan 线性扫描算法重新分配局部寄存器 */
        LINEAR_SCAN
    }

    private final String inputPath;
    private final String outputPath;
    private final String androidJarPath;
    private final String reportDir;
    private final int minSdk;
    private final boolean strictMode;
    private final boolean verifyOutput;
    private final boolean preserveDebugInfo;
    private final boolean dryRun;
    private final long seed;
    private final RegisterAllocationMode registerAllocationMode;
    private final FilterConfig filter;
    private final AnalysisConfig analysis;
    private final PassesConfig passes;
    private final MultiDexConfig multiDex;
    private final ReportConfig report;

    private ObfuscationConfig(Builder builder) {
        this.inputPath = builder.inputPath;
        this.outputPath = builder.outputPath;
        this.androidJarPath = builder.androidJarPath;
        this.reportDir = builder.reportDir;
        this.minSdk = builder.minSdk;
        this.strictMode = builder.strictMode;
        this.verifyOutput = builder.verifyOutput;
        this.preserveDebugInfo = builder.preserveDebugInfo;
        this.dryRun = builder.dryRun;
        this.seed = builder.seed;
        this.registerAllocationMode = builder.registerAllocationMode;
        this.filter = builder.filter;
        this.analysis = builder.analysis;
        this.passes = builder.passes;
        this.multiDex = builder.multiDex;
        this.report = builder.report;
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * 创建默认配置（所有 Pass 默认开启安全保守参数，API 21 兼容）。
     *
     * @return 默认配置对象
     */
    public static ObfuscationConfig defaultConfig() {
        return builder().build();
    }

    /**
     * 基于当前配置返回可修改的构造器副本，便于 CLI 参数覆盖。
     *
     * @return 构造器副本
     */
    public Builder toBuilder() {
        return new Builder()
                .inputPath(inputPath)
                .outputPath(outputPath)
                .androidJarPath(androidJarPath)
                .reportDir(reportDir)
                .minSdk(minSdk)
                .strictMode(strictMode)
                .verifyOutput(verifyOutput)
                .preserveDebugInfo(preserveDebugInfo)
                .dryRun(dryRun)
                .seed(seed)
                .registerAllocationMode(registerAllocationMode)
                .filter(filter)
                .analysis(analysis)
                .passes(passes)
                .multiDex(multiDex)
                .report(report);
    }

    public String getInputPath() {
        return inputPath;
    }

    public String getOutputPath() {
        return outputPath;
    }

    public String getAndroidJarPath() {
        return androidJarPath;
    }

    public String getReportDir() {
        return reportDir;
    }

    public int getMinSdk() {
        return minSdk;
    }

    public boolean isStrictMode() {
        return strictMode;
    }

    public boolean isVerifyOutput() {
        return verifyOutput;
    }

    public boolean isPreserveDebugInfo() {
        return preserveDebugInfo;
    }

    public boolean isDryRun() {
        return dryRun;
    }

    public long getSeed() {
        return seed;
    }

    public RegisterAllocationMode getRegisterAllocationMode() {
        return registerAllocationMode;
    }

    public FilterConfig getFilter() {
        return filter;
    }

    public AnalysisConfig getAnalysis() {
        return analysis;
    }

    public PassesConfig getPasses() {
        return passes;
    }

    public MultiDexConfig getMultiDex() {
        return multiDex;
    }

    public ReportConfig getReport() {
        return report;
    }

    /**
     * 过滤范围配置。
     */
    public static final class FilterConfig {
        private final List<String> includePackages;
        private final List<String> excludePackages;
        private final List<String> includeClasses;
        private final List<String> excludeClasses;
        private final List<String> includeMethods;
        private final List<String> excludeMethods;
        private final List<String> keepAnnotations;
        private final List<String> obfuscateAnnotations;
        private final boolean defaultExcludeSystemPackages;

        public FilterConfig(
                List<String> includePackages,
                List<String> excludePackages,
                List<String> includeClasses,
                List<String> excludeClasses,
                List<String> includeMethods,
                List<String> excludeMethods,
                List<String> keepAnnotations,
                List<String> obfuscateAnnotations,
                boolean defaultExcludeSystemPackages
        ) {
            this.includePackages = immutableCopy(includePackages);
            this.excludePackages = immutableCopy(excludePackages);
            this.includeClasses = immutableCopy(includeClasses);
            this.excludeClasses = immutableCopy(excludeClasses);
            this.includeMethods = immutableCopy(includeMethods);
            this.excludeMethods = immutableCopy(excludeMethods);
            this.keepAnnotations = immutableCopy(keepAnnotations);
            this.obfuscateAnnotations = immutableCopy(obfuscateAnnotations);
            this.defaultExcludeSystemPackages = defaultExcludeSystemPackages;
        }

        public static FilterConfig defaultConfig() {
            return new FilterConfig(
                    List.of(),
                    List.of("android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.", "dalvik.", "com.google.android."),
                    List.of(),
                    List.of(),
                    List.of(),
                    List.of(),
                    List.of("Landroidx/annotation/Keep;", "Landroid/support/annotation/Keep;", "Lio/github/topdeepsk/dexobfuscator/Keep;"),
                    List.of("Lio/github/topdeepsk/dexobfuscator/Obfuscate;"),
                    true
            );
        }

        public List<String> getIncludePackages() {
            return includePackages;
        }

        public List<String> getExcludePackages() {
            return excludePackages;
        }

        public List<String> getIncludeClasses() {
            return includeClasses;
        }

        public List<String> getExcludeClasses() {
            return excludeClasses;
        }

        public List<String> getIncludeMethods() {
            return includeMethods;
        }

        public List<String> getExcludeMethods() {
            return excludeMethods;
        }

        public List<String> getKeepAnnotations() {
            return keepAnnotations;
        }

        public List<String> getObfuscateAnnotations() {
            return obfuscateAnnotations;
        }

        public boolean isDefaultExcludeSystemPackages() {
            return defaultExcludeSystemPackages;
        }
    }

    /**
     * 静态分析开关配置。
     */
    public static final class AnalysisConfig {
        private final boolean enableTypeAnalysis;
        private final boolean enableSsa;
        private final boolean enableCallGraph;
        private final int maxHotLoopDepthForHeavyObfuscation;

        public AnalysisConfig(
                boolean enableTypeAnalysis,
                boolean enableSsa,
                boolean enableCallGraph,
                int maxHotLoopDepthForHeavyObfuscation
        ) {
            this.enableTypeAnalysis = enableTypeAnalysis;
            this.enableSsa = enableSsa;
            this.enableCallGraph = enableCallGraph;
            this.maxHotLoopDepthForHeavyObfuscation = Math.max(0, maxHotLoopDepthForHeavyObfuscation);
        }

        public static AnalysisConfig defaultConfig() {
            return new AnalysisConfig(true, true, true, 1);
        }

        public boolean isEnableTypeAnalysis() {
            return enableTypeAnalysis;
        }

        public boolean isEnableSsa() {
            return enableSsa;
        }

        public boolean isEnableCallGraph() {
            return enableCallGraph;
        }

        public int getMaxHotLoopDepthForHeavyObfuscation() {
            return maxHotLoopDepthForHeavyObfuscation;
        }
    }

    /**
     * 单个混淆 Pass 的通用参数配置。
     */
    public static final class PassOption {
        private final boolean enabled;
        private final double probability;
        private final int intensity;
        private final String mode;
        private final Map<String, String> extras;

        public PassOption(boolean enabled, double probability, int intensity, String mode, Map<String, String> extras) {
            this.enabled = enabled;
            this.probability = Math.max(0.0, Math.min(1.0, probability));
            this.intensity = Math.max(1, intensity);
            this.mode = mode == null ? "" : mode;
            this.extras = extras == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(extras));
        }

        public static PassOption enabled(double probability, int intensity) {
            return new PassOption(true, probability, intensity, "", Map.of());
        }

        public static PassOption enabled(double probability, int intensity, String mode) {
            return new PassOption(true, probability, intensity, mode, Map.of());
        }

        public static PassOption disabled() {
            return new PassOption(false, 0.0, 1, "", Map.of());
        }

        public boolean isEnabled() {
            return enabled;
        }

        public double getProbability() {
            return probability;
        }

        public int getIntensity() {
            return intensity;
        }

        public String getMode() {
            return mode;
        }

        public Map<String, String> getExtras() {
            return extras;
        }
    }

    /**
     * 9 大混淆 Pass 总开关与强度配置。
     */
    public static final class PassesConfig {
        private final PassOption methodSplitting;
        private final PassOption methodMerging;
        private final PassOption methodCallObfuscation;
        private final PassOption dataFlowObfuscation;
        private final PassOption mbaObfuscation;
        private final PassOption instructionSubstitution;
        private final PassOption opaquePredicate;
        private final PassOption controlFlowFlattening;
        private final PassOption exceptionControlFlow;
        private final PassOption registerObfuscation;

        public PassesConfig(
                PassOption methodSplitting,
                PassOption methodMerging,
                PassOption methodCallObfuscation,
                PassOption dataFlowObfuscation,
                PassOption mbaObfuscation,
                PassOption instructionSubstitution,
                PassOption opaquePredicate,
                PassOption controlFlowFlattening,
                PassOption exceptionControlFlow,
                PassOption registerObfuscation
        ) {
            this.methodSplitting = methodSplitting;
            this.methodMerging = methodMerging;
            this.methodCallObfuscation = methodCallObfuscation;
            this.dataFlowObfuscation = dataFlowObfuscation;
            this.mbaObfuscation = mbaObfuscation;
            this.instructionSubstitution = instructionSubstitution;
            this.opaquePredicate = opaquePredicate;
            this.controlFlowFlattening = controlFlowFlattening;
            this.exceptionControlFlow = exceptionControlFlow;
            this.registerObfuscation = registerObfuscation;
        }

        public static PassesConfig defaultConfig() {
            return new PassesConfig(
                    PassOption.enabled(0.6, 1),
                    PassOption.enabled(0.6, 1),
                    PassOption.enabled(0.7, 1, CallObfuscationMode.TRAMPOLINE.name()),
                    PassOption.enabled(0.8, 2),
                    PassOption.enabled(0.7, 1),
                    PassOption.enabled(0.7, 1),
                    PassOption.enabled(0.6, 1),
                    PassOption.enabled(0.7, 1),
                    PassOption.enabled(0.5, 1),
                    PassOption.enabled(0.8, 1)
            );
        }

        public static PassesConfig allDisabled() {
            PassOption off = PassOption.disabled();
            return new PassesConfig(off, off, off, off, off, off, off, off, off, off);
        }

        public PassOption getMethodSplitting() {
            return methodSplitting;
        }

        public PassOption getMethodMerging() {
            return methodMerging;
        }

        public PassOption getMethodCallObfuscation() {
            return methodCallObfuscation;
        }

        public PassOption getDataFlowObfuscation() {
            return dataFlowObfuscation;
        }

        public PassOption getMbaObfuscation() {
            return mbaObfuscation;
        }

        public PassOption getInstructionSubstitution() {
            return instructionSubstitution;
        }

        public PassOption getOpaquePredicate() {
            return opaquePredicate;
        }

        public PassOption getControlFlowFlattening() {
            return controlFlowFlattening;
        }

        public PassOption getExceptionControlFlow() {
            return exceptionControlFlow;
        }

        public PassOption getRegisterObfuscation() {
            return registerObfuscation;
        }
    }

    /**
     * MultiDex 65535 引用上限分包配置。
     */
    public static final class MultiDexConfig {
        private final boolean enabled;
        private final int maxMethodIds;
        private final int maxFieldIds;
        private final int maxTypeIds;
        private final int maxStringIds;
        private final List<String> mainDexKeepClasses;

        public MultiDexConfig(
                boolean enabled,
                int maxMethodIds,
                int maxFieldIds,
                int maxTypeIds,
                int maxStringIds,
                List<String> mainDexKeepClasses
        ) {
            this.enabled = enabled;
            this.maxMethodIds = clampLimit(maxMethodIds);
            this.maxFieldIds = clampLimit(maxFieldIds);
            this.maxTypeIds = clampLimit(maxTypeIds);
            this.maxStringIds = clampLimit(maxStringIds);
            this.mainDexKeepClasses = immutableCopy(mainDexKeepClasses);
        }

        public static MultiDexConfig defaultConfig() {
            return new MultiDexConfig(true, 65535, 65535, 65535, 65535, List.of());
        }

        private static int clampLimit(int value) {
            return value <= 0 ? 65535 : Math.min(value, 65535);
        }

        public boolean isEnabled() {
            return enabled;
        }

        public int getMaxMethodIds() {
            return maxMethodIds;
        }

        public int getMaxFieldIds() {
            return maxFieldIds;
        }

        public int getMaxTypeIds() {
            return maxTypeIds;
        }

        public int getMaxStringIds() {
            return maxStringIds;
        }

        public List<String> getMainDexKeepClasses() {
            return mainDexKeepClasses;
        }
    }

    /**
     * 报告输出配置。
     */
    public static final class ReportConfig {
        private final boolean generateJson;
        private final boolean generateText;
        private final boolean generateCoverage;
        private final boolean generateErrorLog;

        public ReportConfig(boolean generateJson, boolean generateText, boolean generateCoverage, boolean generateErrorLog) {
            this.generateJson = generateJson;
            this.generateText = generateText;
            this.generateCoverage = generateCoverage;
            this.generateErrorLog = generateErrorLog;
        }

        public static ReportConfig defaultConfig() {
            return new ReportConfig(true, true, true, true);
        }

        public boolean isGenerateJson() {
            return generateJson;
        }

        public boolean isGenerateText() {
            return generateText;
        }

        public boolean isGenerateCoverage() {
            return generateCoverage;
        }

        public boolean isGenerateErrorLog() {
            return generateErrorLog;
        }
    }

    /**
     * 不可变配置构造器。
     */
    public static final class Builder {
        private String inputPath = "";
        private String outputPath = "";
        private String androidJarPath = "";
        private String reportDir = "build/reports/dexobfuscator";
        private int minSdk = 21;
        private boolean strictMode = true;
        private boolean verifyOutput = true;
        private boolean preserveDebugInfo = true;
        private boolean dryRun = false;
        private long seed = 20261228L;
        private RegisterAllocationMode registerAllocationMode = RegisterAllocationMode.PRESERVE_LAYOUT;
        private FilterConfig filter = FilterConfig.defaultConfig();
        private AnalysisConfig analysis = AnalysisConfig.defaultConfig();
        private PassesConfig passes = PassesConfig.defaultConfig();
        private MultiDexConfig multiDex = MultiDexConfig.defaultConfig();
        private ReportConfig report = ReportConfig.defaultConfig();

        public Builder inputPath(String inputPath) {
            this.inputPath = inputPath == null ? "" : inputPath;
            return this;
        }

        public Builder outputPath(String outputPath) {
            this.outputPath = outputPath == null ? "" : outputPath;
            return this;
        }

        public Builder androidJarPath(String androidJarPath) {
            this.androidJarPath = androidJarPath == null ? "" : androidJarPath;
            return this;
        }

        public Builder reportDir(String reportDir) {
            this.reportDir = reportDir == null ? "" : reportDir;
            return this;
        }

        public Builder minSdk(int minSdk) {
            this.minSdk = Math.max(21, minSdk);
            return this;
        }

        public Builder strictMode(boolean strictMode) {
            this.strictMode = strictMode;
            return this;
        }

        public Builder verifyOutput(boolean verifyOutput) {
            this.verifyOutput = verifyOutput;
            return this;
        }

        public Builder preserveDebugInfo(boolean preserveDebugInfo) {
            this.preserveDebugInfo = preserveDebugInfo;
            return this;
        }

        public Builder dryRun(boolean dryRun) {
            this.dryRun = dryRun;
            return this;
        }

        public Builder seed(long seed) {
            this.seed = seed;
            return this;
        }

        public Builder registerAllocationMode(RegisterAllocationMode registerAllocationMode) {
            this.registerAllocationMode = registerAllocationMode == null
                    ? RegisterAllocationMode.PRESERVE_LAYOUT : registerAllocationMode;
            return this;
        }

        public Builder filter(FilterConfig filter) {
            this.filter = filter == null ? FilterConfig.defaultConfig() : filter;
            return this;
        }

        public Builder analysis(AnalysisConfig analysis) {
            this.analysis = analysis == null ? AnalysisConfig.defaultConfig() : analysis;
            return this;
        }

        public Builder passes(PassesConfig passes) {
            this.passes = passes == null ? PassesConfig.defaultConfig() : passes;
            return this;
        }

        public Builder multiDex(MultiDexConfig multiDex) {
            this.multiDex = multiDex == null ? MultiDexConfig.defaultConfig() : multiDex;
            return this;
        }

        public Builder report(ReportConfig report) {
            this.report = report == null ? ReportConfig.defaultConfig() : report;
            return this;
        }

        public ObfuscationConfig build() {
            return new ObfuscationConfig(this);
        }
    }

    private static List<String> immutableCopy(List<String> list) {
        if (list == null || list.isEmpty()) {
            return List.of();
        }
        return Collections.unmodifiableList(new ArrayList<>(list));
    }
}
