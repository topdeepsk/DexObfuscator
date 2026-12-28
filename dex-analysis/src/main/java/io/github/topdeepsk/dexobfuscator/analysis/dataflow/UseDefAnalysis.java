package io.github.topdeepsk.dexobfuscator.analysis.dataflow;

import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.Set;

/**
 * Use-Def 链分析门面，基于 DefUseAnalysis 提供每个使用点到其到达定值集合的直接查询。
 */
public final class UseDefAnalysis {

    private final DefUseAnalysis defUseAnalysis;

    private UseDefAnalysis(DefUseAnalysis defUseAnalysis) {
        this.defUseAnalysis = defUseAnalysis;
    }

    public static UseDefAnalysis build(MethodIR method) {
        return new UseDefAnalysis(DefUseAnalysis.build(method));
    }

    public static UseDefAnalysis fromDefUse(DefUseAnalysis defUse) {
        return new UseDefAnalysis(defUse);
    }

    public Set<ReachingDefinitions.DefinitionSite> getReachingDefinitionsAt(int blockId, int instructionIndex, int register) {
        return defUseAnalysis.getDefinitionsForUse(new DefUseAnalysis.UseSite(blockId, instructionIndex, register));
    }

    public DefUseAnalysis getDefUseAnalysis() {
        return defUseAnalysis;
    }
}
