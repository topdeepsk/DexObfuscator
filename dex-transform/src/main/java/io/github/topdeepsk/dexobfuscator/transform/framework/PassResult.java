package io.github.topdeepsk.dexobfuscator.transform.framework;

/**
 * Pass 单次执行的返回结果，描述是否发生实际修改、变形计数、分析保留策略与中文说明。
 */
public final class PassResult {

    private final boolean modified;
    private final int transformationCount;
    private final PreservedAnalyses preservedAnalyses;
    private final String detail;

    private PassResult(boolean modified, int transformationCount, PreservedAnalyses preservedAnalyses, String detail) {
        this.modified = modified;
        this.transformationCount = Math.max(0, transformationCount);
        this.preservedAnalyses = preservedAnalyses == null ? PreservedAnalyses.none() : preservedAnalyses;
        this.detail = detail == null ? "" : detail;
    }

    public static PassResult unchanged() {
        return new PassResult(false, 0, PreservedAnalyses.all(), "未触发变换");
    }

    public static PassResult unchanged(String reason) {
        return new PassResult(false, 0, PreservedAnalyses.all(), reason);
    }

    public static PassResult changed(int transformationCount, PreservedAnalyses preservedAnalyses, String detail) {
        return new PassResult(true, Math.max(1, transformationCount), preservedAnalyses, detail);
    }

    public boolean isModified() {
        return modified;
    }

    public int getTransformationCount() {
        return transformationCount;
    }

    public PreservedAnalyses getPreservedAnalyses() {
        return preservedAnalyses;
    }

    public String getDetail() {
        return detail;
    }
}
