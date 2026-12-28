package io.github.topdeepsk.dexobfuscator.cli;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticItem;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticSeverity;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassStatistics;
import io.github.topdeepsk.dexobfuscator.verifier.VerificationResult;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 简体中文报告写出器：负责生成 report.json、report.txt、errors.log 与 coverage.json。
 */
public final class ChineseReportWriter {

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    private ChineseReportWriter() {
    }

    /**
     * 将混淆执行结果、统计信息、覆盖率与诊断日志写入目标报告目录。
     */
    public static void writeAll(
            Path reportDir,
            Path inputPath,
            List<Path> outputFiles,
            ApplicationIR appIR,
            List<PassStatistics> passStats,
            VerificationResult verificationResult,
            DiagnosticCollector diagnostics,
            long totalElapsedMs
    ) throws IOException {
        Files.createDirectories(reportDir);

        int totalClasses = appIR.getClasses().size();
        int syntheticClasses = 0;
        int totalMethods = 0;
        int implementedMethods = 0;
        int totalBlocks = 0;
        int totalInstructions = 0;
        for (ClassIR cls : appIR.getClasses()) {
            if (cls.isSynthetic()) {
                syntheticClasses++;
            }
            for (MethodIR m : cls.getMethods()) {
                totalMethods++;
                if (m.hasImplementation()) {
                    implementedMethods++;
                    totalBlocks += m.getBasicBlocks().size();
                    for (var b : m.getBasicBlocks()) {
                        totalInstructions += b.getInstructions().size();
                    }
                }
            }
        }

        // 1. report.json
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("生成时间", Instant.now().toString());
        report.put("输入路径", inputPath == null ? "" : inputPath.toAbsolutePath().toString());
        List<String> outPaths = new ArrayList<>();
        if (outputFiles != null) {
            for (Path p : outputFiles) {
                outPaths.add(p.toAbsolutePath().toString());
            }
        }
        report.put("输出文件", outPaths);
        report.put("总耗时毫秒", totalElapsedMs);
        report.put("类总数", totalClasses);
        report.put("合成辅助类数量", syntheticClasses);
        report.put("方法总数", totalMethods);
        report.put("含实现方法数", implementedMethods);
        report.put("基本块总数", totalBlocks);
        report.put("IR指令总数", totalInstructions);
        report.put("静态验证通过", verificationResult != null && verificationResult.isStaticVerificationPassed());
        report.put("ART真机校验状态", "未执行（本报告仅包含自研静态验证结论，需在真机/模拟器运行 scripts/verify-dex.ps1 复核）");

        List<Map<String, Object>> passList = new ArrayList<>();
        for (PassStatistics st : passStats) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("pass名称", st.getPassName());
            item.put("已检查方法数", st.getVisitedMethods());
            item.put("已修改方法数", st.getModifiedMethods());
            item.put("已跳过方法数", st.getSkippedMethods());
            item.put("回滚次数", st.getRolledBackMethods());
            item.put("总变形次数", st.getTransformationCount());
            item.put("耗时毫秒", st.getElapsedMillis());
            passList.add(item);
        }
        report.put("混淆Pass统计", passList);
        Files.writeString(reportDir.resolve("report.json"), GSON.toJson(report), StandardCharsets.UTF_8);

        // 2. report.txt
        StringBuilder txt = new StringBuilder();
        txt.append("================ DexObfuscator 混淆执行报告 ================\n");
        txt.append("输入路径：").append(inputPath).append("\n");
        txt.append("输出文件：").append(outPaths.isEmpty() ? "（试运行未写出）" : String.join(", ", outPaths)).append("\n");
        txt.append("总耗时：").append(totalElapsedMs).append(" ms\n");
        txt.append(String.format("应用规模：%d 个类（含 %d 个合成类）、%d 个方法（%d 个有实现）、%d 个基本块、%d 条 IR 指令\n",
                totalClasses, syntheticClasses, totalMethods, implementedMethods, totalBlocks, totalInstructions));
        if (verificationResult != null) {
            txt.append(verificationResult.formatChineseSummary()).append("\n");
        }
        txt.append("\n---------------- 各 Pass 执行统计 ----------------\n");
        for (PassStatistics st : passStats) {
            txt.append(String.format("  - %-28s | 检查=%d, 修改=%d, 跳过=%d, 回滚=%d, 变形=%d, 耗时=%dms\n",
                    st.getPassName(),
                    st.getVisitedMethods(),
                    st.getModifiedMethods(),
                    st.getSkippedMethods(),
                    st.getRolledBackMethods(),
                    st.getTransformationCount(),
                    st.getElapsedMillis()));
        }
        Files.writeString(reportDir.resolve("report.txt"), txt.toString(), StandardCharsets.UTF_8);

        // 3. errors.log
        StringBuilder errLog = new StringBuilder();
        int errCount = 0;
        for (DiagnosticItem entry : diagnostics.getItems()) {
            if (entry.getSeverity() == DiagnosticSeverity.WARNING
                    || entry.getSeverity() == DiagnosticSeverity.ERROR
                    || entry.getSeverity() == DiagnosticSeverity.FATAL) {
                errLog.append(entry).append("\n");
                errCount++;
            }
        }
        if (errCount == 0) {
            errLog.append("无警告或错误诊断记录。\n");
        }
        Files.writeString(reportDir.resolve("errors.log"), errLog.toString(), StandardCharsets.UTF_8);

        // 4. coverage.json
        Map<String, Object> coverage = new LinkedHashMap<>();
        coverage.put("总实现方法数", implementedMethods);
        Map<String, Object> perPassCoverage = new LinkedHashMap<>();
        for (PassStatistics st : passStats) {
            double ratio = implementedMethods == 0 ? 0.0 : (double) st.getModifiedMethods() / implementedMethods;
            Map<String, Object> covItem = new LinkedHashMap<>();
            covItem.put("修改方法数", st.getModifiedMethods());
            covItem.put("变形次数", st.getTransformationCount());
            covItem.put("覆盖率", Math.round(ratio * 10000.0) / 100.0);
            perPassCoverage.put(st.getPassName(), covItem);
        }
        coverage.put("各Pass覆盖率百分比", perPassCoverage);
        Files.writeString(reportDir.resolve("coverage.json"), GSON.toJson(coverage), StandardCharsets.UTF_8);
    }
}
