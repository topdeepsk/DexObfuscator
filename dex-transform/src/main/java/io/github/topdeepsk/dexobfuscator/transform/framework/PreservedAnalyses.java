package io.github.topdeepsk.dexobfuscator.transform.framework;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * 描述单个 Pass 执行完成后仍保持有效的静态分析缓存集合，供 AnalysisManager 精确失效。
 */
public final class PreservedAnalyses {

    /** 可被缓存并按需失效的静态分析类型 */
    public enum AnalysisKind {
        CFG,
        DOMINATOR_TREE,
        LOOP_TREE,
        LIVENESS,
        TYPE_ANALYSIS,
        DEF_USE,
        EXCEPTION_ANALYSIS,
        MONITOR_ANALYSIS,
        CLASS_HIERARCHY,
        CALL_GRAPH
    }

    private final Set<AnalysisKind> preserved;

    private PreservedAnalyses(Set<AnalysisKind> preserved) {
        this.preserved = Collections.unmodifiableSet(preserved);
    }

    /** 保留所有分析结果（通常用于未修改 IR 的 Pass） */
    public static PreservedAnalyses all() {
        return new PreservedAnalyses(EnumSet.allOf(AnalysisKind.class));
    }

    /** 令所有分析结果全部失效 */
    public static PreservedAnalyses none() {
        return new PreservedAnalyses(EnumSet.noneOf(AnalysisKind.class));
    }

    /** 仅保留指定分析结果 */
    public static PreservedAnalyses of(AnalysisKind... kinds) {
        EnumSet<AnalysisKind> set = EnumSet.noneOf(AnalysisKind.class);
        if (kinds != null) {
            Collections.addAll(set, kinds);
        }
        return new PreservedAnalyses(set);
    }

    /** 保留方法内 CFG/循环/异常结构（适合仅做局部指令替换或寄存器洗牌的 Pass） */
    public static PreservedAnalyses preserveControlFlow() {
        return of(
                AnalysisKind.CFG,
                AnalysisKind.DOMINATOR_TREE,
                AnalysisKind.LOOP_TREE,
                AnalysisKind.EXCEPTION_ANALYSIS,
                AnalysisKind.MONITOR_ANALYSIS,
                AnalysisKind.CLASS_HIERARCHY,
                AnalysisKind.CALL_GRAPH
        );
    }

    public boolean preserves(AnalysisKind kind) {
        return preserved.contains(kind);
    }

    public Set<AnalysisKind> getPreserved() {
        return preserved;
    }
}
