package io.github.topdeepsk.dexobfuscator.transform.framework;

import io.github.topdeepsk.dexobfuscator.analysis.cha.CallGraph;
import io.github.topdeepsk.dexobfuscator.analysis.cha.ClassHierarchy;
import io.github.topdeepsk.dexobfuscator.analysis.dataflow.DefUseAnalysis;
import io.github.topdeepsk.dexobfuscator.analysis.dom.DominatorTree;
import io.github.topdeepsk.dexobfuscator.analysis.exception.ExceptionAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.liveness.LivenessAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.loop.LoopAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.loop.LoopNestTree;
import io.github.topdeepsk.dexobfuscator.analysis.monitor.MonitorAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalyzer;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.HashMap;
import java.util.Map;

/**
 * 静态分析缓存管理器：统一管理应用级与方法级分析结果，避免重复计算，
 * 并根据 Pass 返回的 PreservedAnalyses 自动执行精准缓存失效。
 */
public final class AnalysisManager {

    private final ApplicationIR application;
    private final TypeAnalyzer typeAnalyzer;

    private ClassHierarchy classHierarchy;
    private CallGraph callGraph;

    private static final int MAX_METHOD_CACHE_ENTRIES = 256;

    private final Map<String, DominatorTree> domTreeCache = new HashMap<>();
    private final Map<String, LoopNestTree> loopTreeCache = new HashMap<>();
    private final Map<String, LivenessAnalyzer.LivenessResult> livenessCache = new HashMap<>();
    private final Map<String, TypeAnalysisResult> typeCache = new HashMap<>();
    private final Map<String, DefUseAnalysis> defUseCache = new HashMap<>();
    private final Map<String, ExceptionAnalyzer.ExceptionAnalysisResult> exceptionCache = new HashMap<>();
    private final Map<String, MonitorAnalyzer.MonitorAnalysisResult> monitorCache = new HashMap<>();

    public AnalysisManager(ApplicationIR application) {
        this.application = application;
        this.typeAnalyzer = new TypeAnalyzer(application != null ? application.getSourceApplication() : null);
    }

    public TypeAnalyzer getTypeAnalyzer() {
        return typeAnalyzer;
    }

    public ClassHierarchy getClassHierarchy() {
        if (classHierarchy == null) {
            classHierarchy = ClassHierarchy.build(application);
        }
        return classHierarchy;
    }

    public CallGraph getCallGraph() {
        if (callGraph == null) {
            callGraph = CallGraph.build(application, getClassHierarchy());
        }
        return callGraph;
    }

    public ControlFlowGraph getCfg(MethodIR method) {
        return method.getOrBuildCfg();
    }

    public DominatorTree getDominatorTree(MethodIR method) {
        if (domTreeCache.size() >= MAX_METHOD_CACHE_ENTRIES) {
            domTreeCache.clear();
        }
        return domTreeCache.computeIfAbsent(method.getSignature(), k -> DominatorTree.build(method.getOrBuildCfg()));
    }

    public LoopNestTree getLoopNestTree(MethodIR method) {
        if (loopTreeCache.size() >= MAX_METHOD_CACHE_ENTRIES) {
            loopTreeCache.clear();
        }
        return loopTreeCache.computeIfAbsent(method.getSignature(),
                k -> LoopAnalyzer.analyze(method.getOrBuildCfg(), getDominatorTree(method)));
    }

    public LivenessAnalyzer.LivenessResult getLiveness(MethodIR method) {
        if (livenessCache.size() >= MAX_METHOD_CACHE_ENTRIES) {
            livenessCache.clear();
        }
        return livenessCache.computeIfAbsent(method.getSignature(), k -> LivenessAnalyzer.analyze(method));
    }

    public TypeAnalysisResult getTypeAnalysis(MethodIR method) {
        if (typeCache.size() >= MAX_METHOD_CACHE_ENTRIES) {
            typeCache.clear();
        }
        return typeCache.computeIfAbsent(method.getSignature(), k -> typeAnalyzer.analyzeOnIR(method));
    }

    public DefUseAnalysis getDefUse(MethodIR method) {
        if (defUseCache.size() >= MAX_METHOD_CACHE_ENTRIES) {
            defUseCache.clear();
        }
        return defUseCache.computeIfAbsent(method.getSignature(), k -> DefUseAnalysis.build(method));
    }

    public ExceptionAnalyzer.ExceptionAnalysisResult getExceptionAnalysis(MethodIR method) {
        if (exceptionCache.size() >= MAX_METHOD_CACHE_ENTRIES) {
            exceptionCache.clear();
        }
        return exceptionCache.computeIfAbsent(method.getSignature(), k -> ExceptionAnalyzer.analyze(method));
    }

    public MonitorAnalyzer.MonitorAnalysisResult getMonitorAnalysis(MethodIR method) {
        if (monitorCache.size() >= MAX_METHOD_CACHE_ENTRIES) {
            monitorCache.clear();
        }
        return monitorCache.computeIfAbsent(method.getSignature(), k -> MonitorAnalyzer.analyze(method));
    }

    /**
     * 释放全部方法级缓存（保留应用级 CHA 与 CallGraph），防止处理数万方法大型 APK 时堆内存累积。
     */
    public void clearMethodCaches() {
        domTreeCache.clear();
        loopTreeCache.clear();
        livenessCache.clear();
        typeCache.clear();
        defUseCache.clear();
        exceptionCache.clear();
        monitorCache.clear();
    }

    /**
     * 按 PreservedAnalyses 失效指定方法的分析缓存。
     *
     * @param method    被修改的方法 IR
     * @param preserved Pass 声明保留的分析集合
     */
    public void invalidateMethod(MethodIR method, PreservedAnalyses preserved) {
        if (method == null) {
            return;
        }
        PreservedAnalyses p = preserved == null ? PreservedAnalyses.none() : preserved;
        String sig = method.getSignature();
        if (!p.preserves(PreservedAnalyses.AnalysisKind.CFG)) {
            method.invalidateCfg();
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.DOMINATOR_TREE)) {
            domTreeCache.remove(sig);
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.LOOP_TREE)) {
            loopTreeCache.remove(sig);
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.LIVENESS)) {
            livenessCache.remove(sig);
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.TYPE_ANALYSIS)) {
            typeCache.remove(sig);
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.DEF_USE)) {
            defUseCache.remove(sig);
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.EXCEPTION_ANALYSIS)) {
            exceptionCache.remove(sig);
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.MONITOR_ANALYSIS)) {
            monitorCache.remove(sig);
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.CLASS_HIERARCHY)) {
            classHierarchy = null;
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.CALL_GRAPH)) {
            callGraph = null;
        }
    }

    /**
     * 失效全应用范围的全部缓存（用于类级或应用级结构改写后）。
     *
     * @param preserved Pass 声明保留的分析集合
     */
    public void invalidateAll(PreservedAnalyses preserved) {
        PreservedAnalyses p = preserved == null ? PreservedAnalyses.none() : preserved;
        if (!p.preserves(PreservedAnalyses.AnalysisKind.DOMINATOR_TREE)) {
            domTreeCache.clear();
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.LOOP_TREE)) {
            loopTreeCache.clear();
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.LIVENESS)) {
            livenessCache.clear();
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.TYPE_ANALYSIS)) {
            typeCache.clear();
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.DEF_USE)) {
            defUseCache.clear();
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.EXCEPTION_ANALYSIS)) {
            exceptionCache.clear();
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.MONITOR_ANALYSIS)) {
            monitorCache.clear();
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.CLASS_HIERARCHY)) {
            classHierarchy = null;
        }
        if (!p.preserves(PreservedAnalyses.AnalysisKind.CALL_GRAPH)) {
            callGraph = null;
        }
    }
}
