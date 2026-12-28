package io.github.topdeepsk.dexobfuscator.core.diagnostic;

import java.time.Instant;
import java.util.Objects;

/**
 * 不可变诊断条目，用于记录静态分析、混淆变换或验证阶段产生的结构化中文诊断信息。
 */
public final class DiagnosticItem {

    private final DiagnosticSeverity severity;
    private final String category;
    private final String code;
    private final String message;
    private final String className;
    private final String methodSignature;
    private final Integer codeOffset;
    private final String detail;
    private final String timestamp;

    /**
     * 构造诊断条目。
     *
     * @param severity        严重级别
     * @param category        分类（如前端、IR、分析、变换、后端、验证）
     * @param code            错误或诊断编码
     * @param message         简体中文核心描述
     * @param className       关联类名（可空）
     * @param methodSignature 关联方法签名（可空）
     * @param codeOffset      关联字节码偏移（可空）
     * @param detail          补充上下文详情（可空）
     */
    public DiagnosticItem(
            DiagnosticSeverity severity,
            String category,
            String code,
            String message,
            String className,
            String methodSignature,
            Integer codeOffset,
            String detail
    ) {
        this.severity = Objects.requireNonNull(severity, "诊断严重级别不能为空");
        this.category = Objects.requireNonNull(category, "诊断分类不能为空");
        this.code = Objects.requireNonNull(code, "诊断编码不能为空");
        this.message = Objects.requireNonNull(message, "诊断消息不能为空");
        this.className = className;
        this.methodSignature = methodSignature;
        this.codeOffset = codeOffset;
        this.detail = detail;
        this.timestamp = Instant.now().toString();
    }

    public DiagnosticSeverity getSeverity() {
        return severity;
    }

    public String getCategory() {
        return category;
    }

    public String getCode() {
        return code;
    }

    public String getMessage() {
        return message;
    }

    public String getClassName() {
        return className;
    }

    public String getMethodSignature() {
        return methodSignature;
    }

    public Integer getCodeOffset() {
        return codeOffset;
    }

    public String getDetail() {
        return detail;
    }

    public String getTimestamp() {
        return timestamp;
    }

    /**
     * 格式化为适合控制台与 errors.log 输出的简体中文单行文本。
     *
     * @return 格式化文本
     */
    public String formatChinese() {
        StringBuilder sb = new StringBuilder();
        sb.append('[').append(severity.getChineseLabel()).append(']')
                .append('[').append(category).append(']')
                .append('[').append(code).append("] ")
                .append(message);
        if (className != null && !className.isBlank()) {
            sb.append(" | 类=").append(className);
        }
        if (methodSignature != null && !methodSignature.isBlank()) {
            sb.append(" | 方法=").append(methodSignature);
        }
        if (codeOffset != null) {
            sb.append(" | 偏移=0x").append(Integer.toHexString(codeOffset));
        }
        if (detail != null && !detail.isBlank()) {
            sb.append(" | 详情=").append(detail);
        }
        return sb.toString();
    }

    @Override
    public String toString() {
        return formatChinese();
    }
}
