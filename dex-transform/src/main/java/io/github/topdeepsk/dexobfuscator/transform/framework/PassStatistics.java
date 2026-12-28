package io.github.topdeepsk.dexobfuscator.transform.framework;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 单个 Pass 或整条流水线的执行统计信息，用于生成简体中文报告与覆盖率统计。
 */
public final class PassStatistics {

    private final String passName;
    private int visitedClasses;
    private int visitedMethods;
    private int modifiedMethods;
    private int skippedMethods;
    private int rolledBackMethods;
    private int transformationCount;
    private long elapsedMillis;
    private final Map<String, Integer> customCounters = new LinkedHashMap<>();

    public PassStatistics(String passName) {
        this.passName = passName;
    }

    public String getPassName() {
        return passName;
    }

    public int getVisitedClasses() {
        return visitedClasses;
    }

    public void incrementVisitedClasses() {
        this.visitedClasses++;
    }

    public int getVisitedMethods() {
        return visitedMethods;
    }

    public void incrementVisitedMethods() {
        this.visitedMethods++;
    }

    public int getModifiedMethods() {
        return modifiedMethods;
    }

    public void incrementModifiedMethods() {
        this.modifiedMethods++;
    }

    public int getSkippedMethods() {
        return skippedMethods;
    }

    public void incrementSkippedMethods() {
        this.skippedMethods++;
    }

    public int getRolledBackMethods() {
        return rolledBackMethods;
    }

    public void incrementRolledBackMethods() {
        this.rolledBackMethods++;
    }

    public int getTransformationCount() {
        return transformationCount;
    }

    public void addTransformations(int delta) {
        if (delta > 0) {
            this.transformationCount += delta;
        }
    }

    public long getElapsedMillis() {
        return elapsedMillis;
    }

    public void setElapsedMillis(long elapsedMillis) {
        this.elapsedMillis = elapsedMillis;
    }

    public void incrementCounter(String key, int delta) {
        if (key != null && delta != 0) {
            customCounters.merge(key, delta, Integer::sum);
        }
    }

    public Map<String, Integer> getCustomCounters() {
        return Collections.unmodifiableMap(customCounters);
    }

    public String formatChineseSummary() {
        return String.format(
                "Pass[%s]：检查方法 %d，成功变换 %d（变形点 %d 处），跳过 %d，验证回滚 %d，耗时 %d ms",
                passName, visitedMethods, modifiedMethods, transformationCount, skippedMethods, rolledBackMethods, elapsedMillis
        );
    }
}
