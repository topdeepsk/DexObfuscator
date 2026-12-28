package io.github.topdeepsk.dexobfuscator.cli;

import io.github.topdeepsk.dexobfuscator.analysis.cha.CallGraph;
import io.github.topdeepsk.dexobfuscator.analysis.cha.ClassHierarchy;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.SSAConstructor;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.SSAForm;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalyzer;
import io.github.topdeepsk.dexobfuscator.backend.emit.DexOutputWriter;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfigLoader;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticItem;
import io.github.topdeepsk.dexobfuscator.frontend.DexApplication;
import io.github.topdeepsk.dexobfuscator.frontend.MultiDexLoader;
import io.github.topdeepsk.dexobfuscator.frontend.ScopeFilter;
import io.github.topdeepsk.dexobfuscator.ir.IRBuilder;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowEdge;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.transform.framework.Pass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassManager;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassStatistics;
import io.github.topdeepsk.dexobfuscator.transform.passes.ObfuscationPipelineFactory;
import io.github.topdeepsk.dexobfuscator.verifier.DexVerifier;
import io.github.topdeepsk.dexobfuscator.verifier.IRVerifier;
import io.github.topdeepsk.dexobfuscator.verifier.VerificationResult;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;

/**
 * DexObfuscator 命令行总入口，提供 8 个完整子命令及规范简体中文交互体验。
 */
@Command(
        name = "DexObfuscator",
        mixinStandardHelpOptions = true,
        version = "DexObfuscator 1.0.0",
        description = "独立 Android Dalvik DEX 语义保持静态分析与字节码混淆工具链。",
        subcommands = {
                DexObfuscatorCli.AnalyzeCommand.class,
                DexObfuscatorCli.VerifyCommand.class,
                DexObfuscatorCli.RoundtripCommand.class,
                DexObfuscatorCli.ObfuscateCommand.class,
                DexObfuscatorCli.DumpIrCommand.class,
                DexObfuscatorCli.DumpCfgCommand.class,
                DexObfuscatorCli.DumpSsaCommand.class,
                DexObfuscatorCli.ListPassesCommand.class
        }
)
public final class DexObfuscatorCli implements Callable<Integer> {

    public static void main(String[] args) {
        int exitCode = execute(args);
        System.exit(exitCode);
    }

    /**
     * 供测试或嵌入调用的入口方法（不调用 System.exit）。
     */
    public static int execute(String... args) {
        CommandLine cmd = new CommandLine(new DexObfuscatorCli());
        return cmd.execute(args);
    }

    @Override
    public Integer call() {
        CommandLine.usage(this, System.out);
        return 0;
    }

    /**
     * 子命令 1：analyze —— 静态分析 DEX/MultiDex 结构、类继承层次与调用图。
     */
    @Command(name = "analyze", description = "静态分析输入 DEX 或 MultiDex 目录的类、方法、指令与调用图概况。")
    static final class AnalyzeCommand implements Callable<Integer> {
        @Option(names = {"-i", "--input"}, required = true, description = "输入 DEX 文件或 MultiDex 目录路径")
        Path input;

        @Override
        public Integer call() {
            try {
                DiagnosticCollector diagnostics = new DiagnosticCollector();
                DexApplication app = MultiDexLoader.load(input, diagnostics);
                ApplicationIR appIR = IRBuilder.build(app, diagnostics);
                ClassHierarchy hierarchy = ClassHierarchy.build(appIR);
                CallGraph callGraph = CallGraph.build(appIR, hierarchy);

                int classCount = appIR.getClasses().size();
                int methodCount = 0;
                int implCount = 0;
                int blockCount = 0;
                int instrCount = 0;
                for (ClassIR cls : appIR.getClasses()) {
                    for (MethodIR m : cls.getMethods()) {
                        methodCount++;
                        if (m.hasImplementation()) {
                            implCount++;
                            blockCount += m.getBasicBlocks().size();
                            for (BasicBlock b : m.getBasicBlocks()) {
                                instrCount += b.getInstructions().size();
                            }
                        }
                    }
                }
                System.out.println("================ DEX 静态分析报告 ================");
                System.out.println("输入路径：" + input.toAbsolutePath());
                System.out.println("DEX 版本：DEX " + appIR.getVersionInfo().getDexVersion()
                        + "（API " + appIR.getVersionInfo().getApiLevel() + "）");
                System.out.printf("统计结果：%d 个有效类（按顺序去重跳过 %d 个重复类），%d 个方法（%d 个含实现），%d 个基本块，%d 条 IR 指令%n",
                        classCount, app.getDuplicateSkippedClasses().size(), methodCount, implCount, blockCount, instrCount);
                System.out.printf("调用图概况：共扫描 %d 处调用点%n", callGraph.getAllCallSites().size());
                System.out.println("诊断条目：" + diagnostics.getItems().size() + " 条");
                return diagnostics.hasErrors() ? 2 : 0;
            } catch (Exception ex) {
                System.err.println("静态分析失败：" + ex.getMessage());
                return 1;
            }
        }
    }

    /**
     * 子命令 2：verify —— 执行独立静态验证器校验。
     */
    @Command(name = "verify", description = "对输入 DEX 或 MultiDex 目录执行全量静态不变量校验。")
    static final class VerifyCommand implements Callable<Integer> {
        @Option(names = {"-i", "--input"}, required = true, description = "输入 DEX 文件或 MultiDex 目录路径")
        Path input;

        @Option(names = {"--check-ssa"}, defaultValue = "true", description = "是否启用 SSA 支配与完整性校验（默认 true）")
        boolean checkSsa;

        @Override
        public Integer call() {
            try {
                VerificationResult res = DexVerifier.verifyPath(input, checkSsa);
                System.out.println(res.formatChineseSummary());
                for (DiagnosticItem e : res.getDiagnostics().getItems()) {
                    System.out.println("  " + e);
                }
                return res.isStaticVerificationPassed() ? 0 : 2;
            } catch (Exception ex) {
                System.err.println("静态验证异常：" + ex.getMessage());
                return 1;
            }
        }
    }

    /**
     * 子命令 3：roundtrip —— 无混淆回写验证（前端加载 -> IR -> 后端发射 -> 静态验证）。
     */
    @Command(name = "roundtrip", description = "执行零混淆 DEX->IR->DEX 回写并校验输出合法性。")
    static final class RoundtripCommand implements Callable<Integer> {
        @Option(names = {"-i", "--input"}, required = true, description = "输入 DEX 文件或 MultiDex 目录路径")
        Path input;

        @Option(names = {"-o", "--output"}, required = true, description = "输出 DEX 文件或目录路径")
        Path output;

        @Override
        public Integer call() {
            try {
                DiagnosticCollector diagnostics = new DiagnosticCollector();
                ObfuscationConfig config = ObfuscationConfig.defaultConfig();
                DexApplication app = MultiDexLoader.load(input, diagnostics);
                ApplicationIR appIR = IRBuilder.build(app, diagnostics);
                List<Path> written = DexOutputWriter.writeApplication(appIR, output, config, null);
                VerificationResult res = DexVerifier.verifyPath(output, false);
                System.out.println("回写完成，输出文件数：" + written.size());
                for (Path p : written) {
                    System.out.println("  -> " + p.toAbsolutePath());
                }
                System.out.println(res.formatChineseSummary());
                return res.isStaticVerificationPassed() ? 0 : 2;
            } catch (Exception ex) {
                System.err.println("回写失败：" + ex.getMessage());
                return 1;
            }
        }
    }

    /**
     * 子命令 4：obfuscate（别名 transform）—— 执行全流水线语义保持混淆并输出报告。
     */
    @Command(
            name = "obfuscate",
            aliases = {"transform"},
            description = "对输入 DEX/MultiDex 执行多 Pass 语义保持混淆、静态验证并输出中文报告。"
    )
    static final class ObfuscateCommand implements Callable<Integer> {
        @Option(names = {"-i", "--input"}, required = true, description = "输入 DEX 文件或 MultiDex 目录路径")
        Path input;

        @Option(names = {"-o", "--output"}, required = true, description = "输出 DEX 文件或目录路径")
        Path output;

        @Option(names = {"-c", "--config"}, description = "JSON 混淆配置文件路径（可选，未指定时采用默认配置）")
        Path configPath;

        @Option(names = {"-r", "--report-dir"}, description = "中文报告输出目录（生成 report.json/report.txt/errors.log/coverage.json）")
        Path reportDir;

        @Option(names = {"--seed"}, description = "覆盖随机种子（用于确定性复现）")
        Long seed;

        @Option(names = {"--min-sdk"}, description = "覆盖目标 minSdk（如 21、26）")
        Integer minSdk;

        @Option(names = {"--dry-run"}, defaultValue = "false", description = "仅在内存中执行混淆与验证，不写出目标 DEX 文件")
        boolean dryRun;

        @Option(names = {"--verify"}, defaultValue = "true", negatable = true, description = "写出后执行静态验证器复核（默认启用）")
        boolean verifyOutput;

        @Option(names = {"--passes"}, description = "仅启用指定的 Pass 名称列表（逗号分隔，如 mba-obfuscation,register-obfuscation）")
        String onlyPasses;

        @Override
        public Integer call() {
            long startMs = System.currentTimeMillis();
            try {
                ObfuscationConfig baseConfig = configPath != null
                        ? ObfuscationConfigLoader.load(configPath)
                        : ObfuscationConfig.defaultConfig();

                ObfuscationConfig effectiveConfig = applyCliOverrides(baseConfig);
                DiagnosticCollector diagnostics = new DiagnosticCollector();

                DexApplication app = MultiDexLoader.load(input, diagnostics);
                ScopeFilter scopeFilter = new ScopeFilter(effectiveConfig.getFilter());
                ApplicationIR appIR = IRBuilder.build(app, scopeFilter, diagnostics);

                PassContext context = new PassContext(effectiveConfig, appIR, diagnostics);
                PassManager passManager = ObfuscationPipelineFactory.createDefaultPipeline(IRVerifier::verifyMethod);
                List<PassStatistics> stats = passManager.runAll(context);

                List<Path> writtenFiles = List.of();
                VerificationResult verifyRes;

                if (dryRun || effectiveConfig.isDryRun()) {
                    verifyRes = DexVerifier.verifyApplicationIR(appIR, new TypeAnalyzer(app), false, diagnostics);
                    System.out.println("试运行模式（dry-run）：已完成内存混淆与 IR 静态验证，未写出磁盘文件。");
                } else {
                    writtenFiles = DexOutputWriter.writeApplication(appIR, output, effectiveConfig, null);
                    if (verifyOutput && effectiveConfig.isVerifyOutput()) {
                        verifyRes = DexVerifier.verifyPath(output, false);
                    } else {
                        verifyRes = DexVerifier.verifyApplicationIR(appIR, new TypeAnalyzer(app), false, diagnostics);
                    }
                    System.out.println("混淆写出完成，共生成 " + writtenFiles.size() + " 个 DEX 文件：");
                    for (Path p : writtenFiles) {
                        System.out.println("  -> " + p.toAbsolutePath());
                    }
                }

                long elapsedMs = System.currentTimeMillis() - startMs;
                System.out.println(verifyRes.formatChineseSummary());
                for (PassStatistics st : stats) {
                    if (st.getModifiedMethods() > 0 || st.getRolledBackMethods() > 0) {
                        System.out.printf("  [Pass] %-26s 修改=%d 变形=%d 回滚=%d 耗时=%dms%n",
                                st.getPassName(), st.getModifiedMethods(), st.getTransformationCount(),
                                st.getRolledBackMethods(), st.getElapsedMillis());
                    }
                }

                Path targetReportDir = reportDir != null ? reportDir
                        : (effectiveConfig.getReportDir() != null ? Path.of(effectiveConfig.getReportDir()) : null);
                if (targetReportDir != null) {
                    ChineseReportWriter.writeAll(
                            targetReportDir, input, writtenFiles, appIR, stats, verifyRes, diagnostics, elapsedMs
                    );
                    System.out.println("已生成简体中文报告目录：" + targetReportDir.toAbsolutePath());
                }

                return verifyRes.isStaticVerificationPassed() ? 0 : 2;
            } catch (Exception ex) {
                System.err.println("混淆执行失败：" + ex.getMessage());
                return 1;
            }
        }

        private ObfuscationConfig applyCliOverrides(ObfuscationConfig base) {
            long finalSeed = seed != null ? seed : base.getSeed();
            int finalMinSdk = minSdk != null ? minSdk : base.getMinSdk();
            ObfuscationConfig.PassesConfig passes = base.getPasses();

            if (onlyPasses != null && !onlyPasses.isBlank()) {
                Set<String> enabledSet = new HashSet<>();
                Arrays.stream(onlyPasses.split(","))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .forEach(enabledSet::add);
                passes = new ObfuscationConfig.PassesConfig(
                        selectPass(passes.getMethodSplitting(), enabledSet.contains("method-splitting")),
                        selectPass(passes.getMethodMerging(), enabledSet.contains("method-merging")),
                        selectPass(passes.getMethodCallObfuscation(), enabledSet.contains("method-call-obfuscation")),
                        selectPass(passes.getDataFlowObfuscation(), enabledSet.contains("data-flow-obfuscation")),
                        selectPass(passes.getMbaObfuscation(), enabledSet.contains("mba-obfuscation")),
                        selectPass(passes.getInstructionSubstitution(), enabledSet.contains("instruction-substitution")),
                        selectPass(passes.getOpaquePredicate(), enabledSet.contains("opaque-predicate")),
                        selectPass(passes.getControlFlowFlattening(), enabledSet.contains("control-flow-flattening")),
                        selectPass(passes.getExceptionControlFlow(), enabledSet.contains("exception-control-flow")),
                        selectPass(passes.getRegisterObfuscation(), enabledSet.contains("register-obfuscation"))
                );
            }

            return ObfuscationConfig.builder()
                    .inputPath(input.toString())
                    .outputPath(output.toString())
                    .reportDir(reportDir != null ? reportDir.toString() : base.getReportDir())
                    .minSdk(finalMinSdk)
                    .strictMode(base.isStrictMode())
                    .verifyOutput(verifyOutput && base.isVerifyOutput())
                    .preserveDebugInfo(base.isPreserveDebugInfo())
                    .dryRun(dryRun || base.isDryRun())
                    .seed(finalSeed)
                    .registerAllocationMode(base.getRegisterAllocationMode())
                    .filter(base.getFilter())
                    .analysis(base.getAnalysis())
                    .passes(passes)
                    .multiDex(base.getMultiDex())
                    .report(base.getReport())
                    .build();
        }

        private ObfuscationConfig.PassOption selectPass(ObfuscationConfig.PassOption orig, boolean enable) {
            if (!enable) {
                return ObfuscationConfig.PassOption.disabled();
            }
            return new ObfuscationConfig.PassOption(
                    true,
                    orig.getProbability() > 0 ? orig.getProbability() : 1.0,
                    Math.max(1, orig.getIntensity()),
                    orig.getMode(),
                    orig.getExtras()
            );
        }
    }

    /**
     * 子命令 5：dump-ir —— 导出指定类或方法的 Dalvik IR 文本表示。
     */
    @Command(name = "dump-ir", description = "导出输入 DEX 中匹配类或方法的可读 IR 文本。")
    static final class DumpIrCommand implements Callable<Integer> {
        @Option(names = {"-i", "--input"}, required = true, description = "输入 DEX 文件或目录")
        Path input;

        @Option(names = {"--class"}, description = "按类名子串过滤（可选）")
        String classFilter;

        @Option(names = {"--method"}, description = "按方法名子串过滤（可选）")
        String methodFilter;

        @Option(names = {"-o", "--output"}, description = "导出到指定文本文件（可选，默认输出到控制台）")
        Path outputFile;

        @Override
        public Integer call() {
            try {
                DiagnosticCollector diagnostics = new DiagnosticCollector();
                ApplicationIR appIR = IRBuilder.build(MultiDexLoader.load(input, diagnostics), diagnostics);
                StringBuilder sb = new StringBuilder();
                for (ClassIR cls : appIR.getClasses()) {
                    if (classFilter != null && !cls.getType().contains(classFilter)) {
                        continue;
                    }
                    for (MethodIR m : cls.getMethods()) {
                        if (methodFilter != null && !m.getName().contains(methodFilter)) {
                            continue;
                        }
                        if (m.hasImplementation()) {
                            sb.append(m.dumpText()).append("\n");
                        }
                    }
                }
                emitText(sb.toString(), outputFile);
                return 0;
            } catch (Exception ex) {
                System.err.println("导出 IR 失败：" + ex.getMessage());
                return 1;
            }
        }
    }

    /**
     * 子命令 6：dump-cfg —— 导出控制流图（文本或 Graphviz DOT）。
     */
    @Command(name = "dump-cfg", description = "导出匹配方法的控制流图（支持文本与 DOT 格式）。")
    static final class DumpCfgCommand implements Callable<Integer> {
        @Option(names = {"-i", "--input"}, required = true, description = "输入 DEX 文件或目录")
        Path input;

        @Option(names = {"--class"}, description = "按类名子串过滤（可选）")
        String classFilter;

        @Option(names = {"--method"}, description = "按方法名子串过滤（可选）")
        String methodFilter;

        @Option(names = {"--dot"}, defaultValue = "false", description = "以 Graphviz DOT 格式输出")
        boolean dotFormat;

        @Option(names = {"-o", "--output"}, description = "导出到指定文件（可选）")
        Path outputFile;

        @Override
        public Integer call() {
            try {
                DiagnosticCollector diagnostics = new DiagnosticCollector();
                ApplicationIR appIR = IRBuilder.build(MultiDexLoader.load(input, diagnostics), diagnostics);
                StringBuilder sb = new StringBuilder();
                for (ClassIR cls : appIR.getClasses()) {
                    if (classFilter != null && !cls.getType().contains(classFilter)) {
                        continue;
                    }
                    for (MethodIR m : cls.getMethods()) {
                        if (methodFilter != null && !m.getName().contains(methodFilter)) {
                            continue;
                        }
                        if (!m.hasImplementation()) {
                            continue;
                        }
                        ControlFlowGraph cfg = m.getOrBuildCfg();
                        if (dotFormat) {
                            sb.append("digraph \"").append(m.getSignature()).append("\" {\n");
                            for (BasicBlock b : m.getBasicBlocks()) {
                                sb.append("  BB").append(b.getId()).append(" [label=\"BB").append(b.getId())
                                        .append(" (").append(b.getInstructions().size()).append("条指令)\"];\n");
                            }
                            for (ControlFlowEdge edge : cfg.getAllEdges()) {
                                sb.append("  BB").append(edge.getSourceBlockId()).append(" -> BB")
                                        .append(edge.getTargetBlockId()).append(" [label=\"").append(edge.getType())
                                        .append("\"];\n");
                            }
                            sb.append("}\n");
                        } else {
                            sb.append("方法 CFG：").append(m.getSignature()).append("\n");
                            for (ControlFlowEdge edge : cfg.getAllEdges()) {
                                sb.append("  BB").append(edge.getSourceBlockId()).append(" -> BB")
                                        .append(edge.getTargetBlockId()).append(" [").append(edge.getType()).append("]\n");
                            }
                        }
                    }
                }
                emitText(sb.toString(), outputFile);
                return 0;
            } catch (Exception ex) {
                System.err.println("导出 CFG 失败：" + ex.getMessage());
                return 1;
            }
        }
    }

    /**
     * 子命令 7：dump-ssa —— 导出方法的剪枝 SSA（Pruned SSA）与 Phi 节点信息。
     */
    @Command(name = "dump-ssa", description = "构建并导出匹配方法的 Pruned SSA 与 Phi 节点详情。")
    static final class DumpSsaCommand implements Callable<Integer> {
        @Option(names = {"-i", "--input"}, required = true, description = "输入 DEX 文件或目录")
        Path input;

        @Option(names = {"--class"}, description = "按类名子串过滤（可选）")
        String classFilter;

        @Option(names = {"--method"}, description = "按方法名子串过滤（可选）")
        String methodFilter;

        @Option(names = {"-o", "--output"}, description = "导出到指定文件（可选）")
        Path outputFile;

        @Override
        public Integer call() {
            try {
                DiagnosticCollector diagnostics = new DiagnosticCollector();
                ApplicationIR appIR = IRBuilder.build(MultiDexLoader.load(input, diagnostics), diagnostics);
                StringBuilder sb = new StringBuilder();
                for (ClassIR cls : appIR.getClasses()) {
                    if (classFilter != null && !cls.getType().contains(classFilter)) {
                        continue;
                    }
                    for (MethodIR m : cls.getMethods()) {
                        if (methodFilter != null && !m.getName().contains(methodFilter)) {
                            continue;
                        }
                        if (!m.hasImplementation()) {
                            continue;
                        }
                        SSAForm ssa = SSAConstructor.construct(m);
                        sb.append(ssa.dumpText()).append("\n");
                    }
                }
                emitText(sb.toString(), outputFile);
                return 0;
            } catch (Exception ex) {
                System.err.println("导出 SSA 失败：" + ex.getMessage());
                return 1;
            }
        }
    }

    /**
     * 子命令 8：list-passes —— 按依赖顺序列出全部已注册的混淆 Pass。
     */
    @Command(name = "list-passes", description = "按流水线执行顺序列出全部已注册的语义保持混淆 Pass。")
    static final class ListPassesCommand implements Callable<Integer> {
        @Override
        public Integer call() {
            List<Pass> passes = ObfuscationPipelineFactory.createAllPasses();
            System.out.println("已注册混淆 Pass（共 " + passes.size() + " 项，按严格依赖顺序执行）：");
            for (int i = 0; i < passes.size(); i++) {
                Pass p = passes.get(i);
                System.out.printf("  %2d. %-26s [%-11s] %s%n",
                        i + 1, p.getName(), p.getScope().name(), p.getDescription());
            }
            return 0;
        }
    }

    private static void emitText(String text, Path outputFile) throws Exception {
        if (outputFile != null) {
            if (outputFile.getParent() != null) {
                Files.createDirectories(outputFile.getParent());
            }
            Files.writeString(outputFile, text, StandardCharsets.UTF_8);
            System.out.println("已导出至：" + outputFile.toAbsolutePath());
        } else {
            System.out.print(text);
        }
    }
}
