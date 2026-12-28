package io.github.topdeepsk.dexobfuscator.core.diagnostic;

/**
 * 诊断信息严重级别枚举。
 */
public enum DiagnosticSeverity {
    /** 普通提示信息 */
    INFO("信息"),
    /** 警告信息，流程可继续但存在风险或保守降级 */
    WARNING("警告"),
    /** 错误信息，导致单个方法回滚或验证失败 */
    ERROR("错误"),
    /** 致命错误，导致整体处理中止 */
    FATAL("致命");

    private final String chineseLabel;

    DiagnosticSeverity(String chineseLabel) {
        this.chineseLabel = chineseLabel;
    }

    /**
     * 获取简体中文标签。
     *
     * @return 中文标签
     */
    public String getChineseLabel() {
        return chineseLabel;
    }
}
