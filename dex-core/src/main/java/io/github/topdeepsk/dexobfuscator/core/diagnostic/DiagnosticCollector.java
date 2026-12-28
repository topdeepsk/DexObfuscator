package io.github.topdeepsk.dexobfuscator.core.diagnostic;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * 线程安全的诊断收集器，贯穿加载、分析、变换、发射与验证全流程。
 */
public final class DiagnosticCollector {

    private final List<DiagnosticItem> items = new CopyOnWriteArrayList<>();

    /**
     * 添加一条诊断记录。
     *
     * @param item 诊断条目
     */
    public void add(DiagnosticItem item) {
        items.add(Objects.requireNonNull(item, "诊断条目不能为空"));
    }

    /**
     * 合并另一收集器中的全部诊断条目。
     *
     * @param other 另一诊断收集器
     */
    public void addAll(DiagnosticCollector other) {
        if (other != null) {
            items.addAll(other.items);
        }
    }

    public void info(String category, String code, String message) {
        add(new DiagnosticItem(DiagnosticSeverity.INFO, category, code, message, null, null, null, null));
    }

    public void warning(String category, String code, String message, String className, String methodSignature) {
        add(new DiagnosticItem(DiagnosticSeverity.WARNING, category, code, message, className, methodSignature, null, null));
    }

    public void error(
            String category,
            String code,
            String message,
            String className,
            String methodSignature,
            Integer codeOffset,
            String detail
    ) {
        add(new DiagnosticItem(DiagnosticSeverity.ERROR, category, code, message, className, methodSignature, codeOffset, detail));
    }

    public void fatal(String category, String code, String message, String detail) {
        add(new DiagnosticItem(DiagnosticSeverity.FATAL, category, code, message, null, null, null, detail));
    }

    /**
     * 返回不可变诊断列表快照。
     *
     * @return 全部诊断条目
     */
    public List<DiagnosticItem> getItems() {
        return Collections.unmodifiableList(new ArrayList<>(items));
    }

    /**
     * 返回指定严重级别的诊断条目。
     *
     * @param severity 严重级别
     * @return 筛选后的列表
     */
    public List<DiagnosticItem> getBySeverity(DiagnosticSeverity severity) {
        List<DiagnosticItem> result = new ArrayList<>();
        for (DiagnosticItem item : items) {
            if (item.getSeverity() == severity) {
                result.add(item);
            }
        }
        return Collections.unmodifiableList(result);
    }

    /**
     * 判断是否存在 ERROR 或 FATAL 级别错误。
     *
     * @return 若存在错误返回 true
     */
    public boolean hasErrors() {
        for (DiagnosticItem item : items) {
            if (item.getSeverity() == DiagnosticSeverity.ERROR || item.getSeverity() == DiagnosticSeverity.FATAL) {
                return true;
            }
        }
        return false;
    }

    public long countBySeverity(DiagnosticSeverity severity) {
        long count = 0;
        for (DiagnosticItem item : items) {
            if (item.getSeverity() == severity) {
                count++;
            }
        }
        return count;
    }

    public int size() {
        return items.size();
    }

    /**
     * 生成所有警告与错误的简体中文日志文本，用于写入 errors.log。
     *
     * @return 日志文本
     */
    public String formatErrorLog() {
        StringBuilder sb = new StringBuilder();
        for (DiagnosticItem item : items) {
            if (item.getSeverity() != DiagnosticSeverity.INFO) {
                sb.append(item.getTimestamp()).append(' ').append(item.formatChinese()).append(System.lineSeparator());
            }
        }
        return sb.toString();
    }

    /**
     * 生成中文诊断统计摘要。
     *
     * @return 摘要文本
     */
    public String formatSummary() {
        return String.format(
                "诊断汇总：信息 %d 条，警告 %d 条，错误 %d 条，致命 %d 条",
                countBySeverity(DiagnosticSeverity.INFO),
                countBySeverity(DiagnosticSeverity.WARNING),
                countBySeverity(DiagnosticSeverity.ERROR),
                countBySeverity(DiagnosticSeverity.FATAL)
        );
    }
}
