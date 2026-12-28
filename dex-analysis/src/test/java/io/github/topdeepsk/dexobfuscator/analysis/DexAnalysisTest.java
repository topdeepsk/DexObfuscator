package io.github.topdeepsk.dexobfuscator.analysis;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22b;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction23x;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
import io.github.topdeepsk.dexobfuscator.analysis.cha.CallGraph;
import io.github.topdeepsk.dexobfuscator.analysis.cha.ClassHierarchy;
import io.github.topdeepsk.dexobfuscator.analysis.dataflow.DefUseAnalysis;
import io.github.topdeepsk.dexobfuscator.analysis.dom.DominanceFrontier;
import io.github.topdeepsk.dexobfuscator.analysis.dom.DominatorTree;
import io.github.topdeepsk.dexobfuscator.analysis.dom.PostDominatorTree;
import io.github.topdeepsk.dexobfuscator.analysis.exception.ExceptionAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.liveness.LivenessAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.loop.LoopAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.loop.LoopNestTree;
import io.github.topdeepsk.dexobfuscator.analysis.monitor.MonitorAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.ParallelCopyResolver;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.SSAConstructor;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.SSADestructor;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.SSAForm;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.SSAValidator;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.WebSplitter;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.frontend.DexApplication;
import io.github.topdeepsk.dexobfuscator.frontend.DexLoader;
import io.github.topdeepsk.dexobfuscator.frontend.DexUnit;
import io.github.topdeepsk.dexobfuscator.ir.IRBuilder;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * dex-analysis 全套静态分析引擎单元测试（支配树、循环、类型分析、活性、SSA、WebSplitter、锁与 CHA）。
 */
class DexAnalysisTest {

    @Test
    void testDominatorLoopLivenessSsaAndTypeAnalysis() {
        // 构造带循环累加的方法：sum(int n) { int s=0; int i=0; while (i < n) { s += i; i++; } return s; }
        // v0=s, v1=i, v2=n(param)
        MethodImplementationBuilder mb = new MethodImplementationBuilder(3);
        Label loopHead = mb.getLabel("loopHead");
        Label loopExit = mb.getLabel("loopExit");

        mb.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
        mb.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 0));
        mb.addLabel("loopHead");
        mb.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 1, 2, loopExit));
        mb.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 1));
        mb.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 1, 1, 1));
        mb.addInstruction(new BuilderInstruction10t(Opcode.GOTO, loopHead));
        mb.addLabel("loopExit");
        mb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));

        ImmutableMethod m = new ImmutableMethod(
                "Lcom/demo/LoopTest;", "sum",
                List.of(new ImmutableMethodParameter("I", null, "n")), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, mb.getMethodImplementation()
        );
        ImmutableClassDef cls = new ImmutableClassDef(
                "Lcom/demo/LoopTest;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                null, null, null, null, List.of(m)
        );
        DexUnit unit = DexLoader.wrapDexFile(new ImmutableDexFile(Opcodes.forApi(21), List.of(cls)), null, "classes.dex", 0L, null);
        DexApplication app = new DexApplication(null, false, List.of(unit));
        ApplicationIR appIR = IRBuilder.build(app, null);
        MethodIR method = appIR.findClass("Lcom/demo/LoopTest;").getMethods().get(0);
        ControlFlowGraph cfg = method.getOrBuildCfg();

        // 1. 支配树与循环分析
        DominatorTree dom = DominatorTree.build(cfg);
        assertTrue(dom.dominates(cfg.getEntryBlockId(), 1));
        PostDominatorTree pdom = PostDominatorTree.build(cfg);
        assertTrue(pdom.postDominates(3, 1));
        DominanceFrontier df = DominanceFrontier.compute(cfg, dom);
        assertTrue(df.getFrontier(2).contains(1), "循环体支配边界应包含循环头 BB1");

        LoopNestTree loopTree = LoopAnalyzer.analyze(cfg, dom);
        assertEquals(1, loopTree.getLoops().size(), "应精确识别 1 个自然循环");
        assertEquals(1, loopTree.getLoopDepth(2));
        assertFalse(loopTree.isIrreducible());

        // 2. 活性与 Def-Use 分析
        LivenessAnalyzer.LivenessResult liveness = LivenessAnalyzer.analyze(method);
        assertTrue(liveness.getBlockLiveIn(1).get(0), "循环头入口 v0(sum) 必须活跃");
        assertTrue(liveness.getBlockLiveIn(1).get(1), "循环头入口 v1(i) 必须活跃");
        assertTrue(liveness.getBlockLiveIn(1).get(2), "循环头入口 v2(n) 必须活跃");
        DefUseAnalysis defUse = DefUseAnalysis.build(method);
        assertFalse(defUse.getDefToUses().isEmpty());

        // 3. 复用 dexlib2 的类型分析 + IR 独立不动点类型分析
        TypeAnalyzer typeAnalyzer = new TypeAnalyzer(app);
        TypeAnalysisResult dexlibTypes = typeAnalyzer.analyze(method, true);
        assertTrue(dexlibTypes.isBackedByDexlib2(), "未修改方法应优先复用 dexlib2 MethodAnalyzer");
        assertFalse(dexlibTypes.hasConflicts());

        TypeAnalysisResult irTypes = typeAnalyzer.analyzeOnIR(method);
        assertFalse(irTypes.isBackedByDexlib2());
        assertEquals(TypeState.INT, irTypes.getBlockIn(0).get(2));
        assertEquals(TypeState.ZERO, irTypes.getPostInstructionTypes(0, 0).get(0), "const/4 0 必须识别为 ZERO 而非直接视为纯 INT");

        // 4. SSA 构建、验证与消除
        SSAForm ssa = SSAConstructor.construct(method);
        assertTrue(ssa.getTotalPhiCount() >= 2, "循环头应为循环携带变量 s 与 i 插入 Phi 节点");
        DiagnosticCollector diag = new DiagnosticCollector();
        assertTrue(SSAValidator.validate(ssa, diag), () -> diag.formatErrorLog());
        assertTrue(ssa.dumpText().contains("phi("));
        SSADestructor.destruct(ssa, null);

        // 5. 异常、锁与 CHA/CallGraph
        assertTrue(ExceptionAnalyzer.analyze(method).isValid());
        assertTrue(MonitorAnalyzer.analyze(method).isBalanced());
        ClassHierarchy cha = ClassHierarchy.build(appIR);
        assertTrue(cha.isSubtypeOf("Lcom/demo/LoopTest;", "Ljava/lang/Object;"));
        assertNotNullCallGraph(appIR, cha);
    }

    @Test
    void testWebSplitterSeparatesReusedRegisterOfDifferentTypes() {
        // v0 先当 int 用，随后完全死亡再当 String 用（经典 VerifyError 诱因）
        MethodImplementationBuilder mb = new MethodImplementationBuilder(2);
        Label next = mb.getLabel("next");
        mb.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 5));
        mb.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 1));
        mb.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 0, next));
        mb.addLabel("next");
        mb.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference("hello")));
        mb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));

        ImmutableMethod m = new ImmutableMethod(
                "Lcom/demo/WebDemo;", "reuse",
                List.of(new ImmutableMethodParameter("I", null, "x")), "Ljava/lang/String;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, mb.getMethodImplementation()
        );
        ImmutableClassDef cls = new ImmutableClassDef(
                "Lcom/demo/WebDemo;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                null, null, null, null, List.of(m)
        );
        DexUnit unit = DexLoader.wrapDexFile(new ImmutableDexFile(Opcodes.forApi(21), List.of(cls)), null, "classes.dex", 0L, null);
        ApplicationIR appIR = IRBuilder.build(new DexApplication(null, false, List.of(unit)), null);
        MethodIR method = appIR.findClass("Lcom/demo/WebDemo;").getMethods().get(0);

        int splitCount = WebSplitter.split(method);
        assertTrue(splitCount >= 1, "WebSplitter 应将不同生命周期的 v0 拆分为独立虚拟寄存器");
        assertTrue(method.getTotalVirtualRegisterSpace() > 2);
    }

    @Test
    void testParallelCopyResolverBreaksSwapCycle() {
        Map<Integer, Integer> copies = new LinkedHashMap<>();
        copies.put(0, 1);
        copies.put(1, 0);
        List<ParallelCopyResolver.CopyOp> ops = ParallelCopyResolver.sequentialize(copies, Map.of(0, false, 1, false), 99);
        assertEquals(3, ops.size(), "2 元交换环必须借助临时槽位拆成 3 条顺序复制");
        int[] regs = new int[100];
        regs[0] = 10;
        regs[1] = 20;
        for (ParallelCopyResolver.CopyOp op : ops) {
            regs[op.dst()] = regs[op.src()];
        }
        assertEquals(20, regs[0]);
        assertEquals(10, regs[1]);
    }

    private static void assertNotNullCallGraph(ApplicationIR appIR, ClassHierarchy cha) {
        CallGraph cg = CallGraph.build(appIR, cha);
        assertEquals(0, cg.getAllCallSites().size());
    }
}
