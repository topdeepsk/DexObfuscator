package io.github.topdeepsk.dexobfuscator.tests;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import io.github.topdeepsk.dexobfuscator.backend.emit.DexOutputWriter;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig.PassOption;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig.PassesConfig;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.frontend.DexApplication;
import io.github.topdeepsk.dexobfuscator.frontend.MultiDexLoader;
import io.github.topdeepsk.dexobfuscator.ir.IRBuilder;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.SwitchCaseEntry;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;
import io.github.topdeepsk.dexobfuscator.transform.framework.MethodPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassManager;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassStatistics;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;
import io.github.topdeepsk.dexobfuscator.transform.passes.ControlFlowFlatteningPass;
import io.github.topdeepsk.dexobfuscator.transform.passes.DataFlowObfuscationPass;
import io.github.topdeepsk.dexobfuscator.transform.passes.ExceptionControlFlowPass;
import io.github.topdeepsk.dexobfuscator.transform.passes.InstructionSubstitutionPass;
import io.github.topdeepsk.dexobfuscator.transform.passes.MbaObfuscationPass;
import io.github.topdeepsk.dexobfuscator.transform.passes.MethodCallObfuscationPass;
import io.github.topdeepsk.dexobfuscator.transform.passes.MethodMergingPass;
import io.github.topdeepsk.dexobfuscator.transform.passes.MethodSplittingPass;
import io.github.topdeepsk.dexobfuscator.transform.passes.ObfuscationPipelineFactory;
import io.github.topdeepsk.dexobfuscator.transform.passes.OpaquePredicatePass;
import io.github.topdeepsk.dexobfuscator.transform.passes.RegisterObfuscationPass;
import io.github.topdeepsk.dexobfuscator.verifier.DexVerifier;
import io.github.topdeepsk.dexobfuscator.verifier.IRVerifier;
import io.github.topdeepsk.dexobfuscator.verifier.VerificationResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 9 大混淆 Pass 逐项独立实测、全开联合流水线实测、沙箱失败回滚实测与差分语义等价验证。
 */
final class ObfuscationPassesIntegrationTest {

    @Test
    void testEachOfNinePassesIndividuallyTransformsAndVerifies(@TempDir Path tempDir) throws Exception {
        Path inputDex = TestDexFactory.createObfuscationTargetDex(tempDir.resolve("target.dex"));

        String[] passNames = {
                MethodSplittingPass.NAME,
                MethodMergingPass.NAME,
                MethodCallObfuscationPass.NAME,
                DataFlowObfuscationPass.NAME,
                MbaObfuscationPass.NAME,
                InstructionSubstitutionPass.PASS_NAME,
                OpaquePredicatePass.PASS_NAME,
                ControlFlowFlatteningPass.PASS_NAME,
                ExceptionControlFlowPass.PASS_NAME,
                RegisterObfuscationPass.PASS_NAME
        };

        for (String passName : passNames) {
            ObfuscationConfig config = singlePassConfig(passName);
            DiagnosticCollector diagnostics = new DiagnosticCollector();
            DexApplication app = MultiDexLoader.load(inputDex, diagnostics);
            ApplicationIR appIR = IRBuilder.build(app, diagnostics);

            PassContext ctx = new PassContext(config, appIR, diagnostics);
            PassManager pm = ObfuscationPipelineFactory.createDefaultPipeline(IRVerifier::verifyMethod);
            List<PassStatistics> stats = pm.runAll(ctx);

            PassStatistics targetStat = stats.stream()
                    .filter(s -> s.getPassName().equals(passName))
                    .findFirst()
                    .orElseThrow();

            assertTrue(targetStat.getTransformationCount() > 0,
                    "Pass [" + passName + "] 必须真实发生目标混淆变形，而非空转！");
            assertEquals(0, targetStat.getRolledBackMethods(),
                    "Pass [" + passName + "] 在标准测试集上不应触发异常回滚");

            Path outDex = tempDir.resolve("out_" + passName + ".dex");
            DexOutputWriter.writeApplication(appIR, outDex, config, null);
            VerificationResult vr = DexVerifier.verifyPath(outDex, false);
            assertTrue(vr.isStaticVerificationPassed(),
                    "Pass [" + passName + "] 输出 DEX 静态验证失败：" + vr.getDiagnostics().getItems());
        }
    }

    @Test
    void testAllNinePassesCombinedPipeline(@TempDir Path tempDir) throws Exception {
        Path inputDex = TestDexFactory.createObfuscationTargetDex(tempDir.resolve("all_in.dex"));
        Path outDex = tempDir.resolve("all_out.dex");

        ObfuscationConfig config = allPassesEnabledConfig();
        DiagnosticCollector diagnostics = new DiagnosticCollector();
        ApplicationIR appIR = IRBuilder.build(MultiDexLoader.load(inputDex, diagnostics), diagnostics);

        PassContext ctx = new PassContext(config, appIR, diagnostics);
        PassManager pm = ObfuscationPipelineFactory.createDefaultPipeline(IRVerifier::verifyMethod);
        List<PassStatistics> stats = pm.runAll(ctx);

        int totalTransformations = stats.stream().mapToInt(PassStatistics::getTransformationCount).sum();
        assertTrue(totalTransformations >= 15,
                "9 大 Pass 全开应产生显著累计混淆变形，实际=" + totalTransformations);

        DexOutputWriter.writeApplication(appIR, outDex, config, null);
        VerificationResult vr = DexVerifier.verifyPath(outDex, false);
        assertTrue(vr.isStaticVerificationPassed(),
                "9 大 Pass 全开联合输出静态验证应通过：" + vr.getDiagnostics().getItems());
    }

    @Test
    void testSandboxRollbackOnCorruptingPass(@TempDir Path tempDir) throws Exception {
        Path inputDex = TestDexFactory.createObfuscationTargetDex(tempDir.resolve("rollback_in.dex"));
        DiagnosticCollector diagnostics = new DiagnosticCollector();
        ApplicationIR appIR = IRBuilder.build(MultiDexLoader.load(inputDex, diagnostics), diagnostics);

        MethodIR beforeCalc = findMethod(appIR, TestDexFactory.MAIN_CLASS, "calcInt");
        String beforeDump = beforeCalc.dumpText();

        // 构造一个故意破坏跳转目标的故障 Pass，验证 PassManager 沙箱自动回滚
        MethodPass corruptingPass = new MethodPass() {
            @Override
            public String getName() {
                return "faulty-test-pass";
            }

            @Override
            public String getDescription() {
                return "测试用故障 Pass（故意写入非法跳转目标）";
            }

            @Override
            public PassConfiguration getConfiguration(ObfuscationConfig config) {
                return new PassConfiguration(PassOption.enabled(1.0, 1));
            }

            @Override
            public PassResult runOnMethod(ClassIR classIR, MethodIR method, PassContext context) {
                method.getBasicBlocks().get(0).addInstruction(InstructionIR.gotoBlock(999999));
                method.invalidateCfg();
                return PassResult.changed(1, PreservedAnalyses.none(), "故意破坏跳转");
            }
        };

        PassManager pm = new PassManager(IRVerifier::verifyMethod);
        pm.addPass(corruptingPass);
        List<PassStatistics> stats = pm.runAll(new PassContext(ObfuscationConfig.defaultConfig(), appIR, diagnostics));

        assertTrue(stats.get(0).getRolledBackMethods() > 0, "故障 Pass 必须触发沙箱回滚");
        MethodIR afterCalc = findMethod(appIR, TestDexFactory.MAIN_CLASS, "calcInt");
        assertEquals(beforeDump, afterCalc.dumpText(), "回滚后原方法 IR 必须与执行前完全一致");
    }

    @Test
    void testDifferentialSemanticEquivalenceAcrossPasses(@TempDir Path tempDir) throws Exception {
        Path inputDex = TestDexFactory.createObfuscationTargetDex(tempDir.resolve("diff_in.dex"));
        DiagnosticCollector d1 = new DiagnosticCollector();
        ApplicationIR origIr = IRBuilder.build(MultiDexLoader.load(inputDex, d1), d1);

        // 启用算术/常量/指令替换/不透明谓词/控制流平坦化/异常控制流/寄存器混淆，校验核心纯计算方法返回值比特级一致
        PassesConfig passes = new PassesConfig(
                PassOption.disabled(),
                PassOption.disabled(),
                PassOption.disabled(),
                PassOption.enabled(1.0, 2),
                PassOption.enabled(1.0, 2),
                PassOption.enabled(1.0, 2),
                PassOption.enabled(1.0, 1),
                PassOption.enabled(1.0, 1, "PACKED"),
                PassOption.enabled(1.0, 1),
                PassOption.enabled(1.0, 1)
        );
        ObfuscationConfig cfg = ObfuscationConfig.builder().passes(passes).seed(20261228L).build();
        DiagnosticCollector d2 = new DiagnosticCollector();
        ApplicationIR obfIr = IRBuilder.build(MultiDexLoader.load(inputDex, d2), d2);
        ObfuscationPipelineFactory.createDefaultPipeline(IRVerifier::verifyMethod)
                .runAll(new PassContext(cfg, obfIr, d2));

        int[][] intPairs = {
                {0, 0}, {1, -1}, {42, 17}, {-100, 255},
                {Integer.MAX_VALUE, 1}, {Integer.MIN_VALUE, -1}, {Integer.MAX_VALUE, Integer.MIN_VALUE}
        };

        MethodIR origCalc = findMethod(origIr, TestDexFactory.MAIN_CLASS, "calcInt");
        MethodIR obfCalc = findMethod(obfIr, TestDexFactory.MAIN_CLASS, "calcInt");
        MethodIR origBranch = findMethod(origIr, TestDexFactory.MAIN_CLASS, "branchPhi");
        MethodIR obfBranch = findMethod(obfIr, TestDexFactory.MAIN_CLASS, "branchPhi");
        MethodIR origConst = findMethod(origIr, TestDexFactory.MAIN_CLASS, "constAndAffine");
        MethodIR obfConst = findMethod(obfIr, TestDexFactory.MAIN_CLASS, "constAndAffine");

        Map<String, Integer> staticFields = new HashMap<>();
        for (int[] pair : intPairs) {
            assertEquals(evalIntMethod(origIr, origCalc, staticFields, pair[0], pair[1]),
                    evalIntMethod(obfIr, obfCalc, staticFields, pair[0], pair[1]),
                    "calcInt(" + pair[0] + "," + pair[1] + ") 混淆前后返回值必须比特级一致");
            assertEquals(evalIntMethod(origIr, origBranch, staticFields, pair[0], pair[1]),
                    evalIntMethod(obfIr, obfBranch, staticFields, pair[0], pair[1]),
                    "branchPhi(" + pair[0] + "," + pair[1] + ") 混淆前后返回值必须比特级一致");
            assertEquals(evalIntMethod(origIr, origConst, staticFields, pair[0]),
                    evalIntMethod(obfIr, obfConst, staticFields, pair[0]),
                    "constAndAffine(" + pair[0] + ") 混淆前后返回值必须比特级一致");
        }
    }

    /**
     * 轻量级 Dalvik IR 解释器（仅用于差分语义测试：支持 32 位整型算术/位运算/常量/分支/switch/无栈异常路由/跨类静态字段与静态路由调用）。
     */
    private static int evalIntMethod(ApplicationIR app, MethodIR method, Map<String, Integer> staticFields, int... args) {
        method.canonicalizeRegisterLayout();
        int[] regs = new int[Math.max(method.getRegisterCount(), method.getTotalVirtualRegisterSpace()) + 4];
        int firstParam = method.getRegisterCount() - method.getParameterRegisterCount();
        for (int i = 0; i < args.length; i++) {
            regs[firstParam + i] = args[i];
        }

        List<BasicBlock> blocks = method.getBasicBlocks();
        Map<Integer, Integer> blockIndex = new HashMap<>();
        for (int i = 0; i < blocks.size(); i++) {
            blockIndex.put(blocks.get(i).getId(), i);
        }

        int curIdx = 0;
        int steps = 0;
        while (curIdx >= 0 && curIdx < blocks.size()) {
            if (++steps > 20000) {
                throw new IllegalStateException("解释器步数超限（疑似死循环）：" + method.getSignature());
            }
            BasicBlock bb = blocks.get(curIdx);
            boolean jumped = false;
            for (InstructionIR ins : bb.getInstructions()) {
                Opcode op = ins.getOpcode();
                List<Integer> r = ins.getRegisters();
                switch (op) {
                    case NOP -> { }
                    case CONST_4, CONST_16, CONST, CONST_HIGH16 -> regs[r.get(0)] = ins.getNarrowLiteral();
                    case MOVE, MOVE_FROM16, MOVE_16 -> regs[r.get(0)] = regs[r.get(1)];
                    case ADD_INT -> regs[r.get(0)] = regs[r.get(1)] + regs[r.get(2)];
                    case ADD_INT_2ADDR -> regs[r.get(0)] = regs[r.get(0)] + regs[r.get(1)];
                    case ADD_INT_LIT8, ADD_INT_LIT16 -> regs[r.get(0)] = regs[r.get(1)] + ins.getNarrowLiteral();
                    case SUB_INT -> regs[r.get(0)] = regs[r.get(1)] - regs[r.get(2)];
                    case SUB_INT_2ADDR -> regs[r.get(0)] = regs[r.get(0)] - regs[r.get(1)];
                    case MUL_INT -> regs[r.get(0)] = regs[r.get(1)] * regs[r.get(2)];
                    case MUL_INT_2ADDR -> regs[r.get(0)] = regs[r.get(0)] * regs[r.get(1)];
                    case MUL_INT_LIT8, MUL_INT_LIT16 -> regs[r.get(0)] = regs[r.get(1)] * ins.getNarrowLiteral();
                    case AND_INT -> regs[r.get(0)] = regs[r.get(1)] & regs[r.get(2)];
                    case AND_INT_2ADDR -> regs[r.get(0)] = regs[r.get(0)] & regs[r.get(1)];
                    case AND_INT_LIT8, AND_INT_LIT16 -> regs[r.get(0)] = regs[r.get(1)] & ins.getNarrowLiteral();
                    case OR_INT -> regs[r.get(0)] = regs[r.get(1)] | regs[r.get(2)];
                    case OR_INT_2ADDR -> regs[r.get(0)] = regs[r.get(0)] | regs[r.get(1)];
                    case XOR_INT -> regs[r.get(0)] = regs[r.get(1)] ^ regs[r.get(2)];
                    case XOR_INT_2ADDR -> regs[r.get(0)] = regs[r.get(0)] ^ regs[r.get(1)];
                    case XOR_INT_LIT8, XOR_INT_LIT16 -> regs[r.get(0)] = regs[r.get(1)] ^ ins.getNarrowLiteral();
                    case SHL_INT -> regs[r.get(0)] = regs[r.get(1)] << (regs[r.get(2)] & 31);
                    case SHL_INT_LIT8 -> regs[r.get(0)] = regs[r.get(1)] << (ins.getNarrowLiteral() & 31);
                    case NEG_INT -> regs[r.get(0)] = -regs[r.get(1)];
                    case NOT_INT -> regs[r.get(0)] = ~regs[r.get(1)];
                    case SGET -> {
                        String key = ins.getReference().toString();
                        regs[r.get(0)] = staticFields.getOrDefault(key, 42);
                    }
                    case SPUT -> {
                        String key = ins.getReference().toString();
                        staticFields.put(key, regs[r.get(0)]);
                    }
                    case INVOKE_STATIC -> {
                        com.android.tools.smali.dexlib2.iface.reference.MethodReference mr =
                                (com.android.tools.smali.dexlib2.iface.reference.MethodReference) ins.getReference();
                        MethodIR callee = findMethod(app, mr.getDefiningClass(), mr.getName());
                        int[] callArgs = new int[r.size()];
                        for (int k = 0; k < r.size(); k++) {
                            callArgs[k] = regs[r.get(k)];
                        }
                        int retVal = evalIntMethod(app, callee, staticFields, callArgs);
                        if (ins.getFusedMoveResult() != null) {
                            regs[ins.getFusedMoveResult().getResultRegister()] = retVal;
                        }
                    }
                    case SGET_OBJECT -> {
                        // 合成单例异常对象占位句柄
                        regs[r.get(0)] = 1;
                    }
                    case MOVE_EXCEPTION -> regs[r.get(0)] = 1;
                    case THROW -> {
                        // 查找当前块对应的 TryRegion CatchHandler 路由
                        Integer catchTarget = null;
                        for (TryRegion tr : method.getTryRegions()) {
                            if (tr.protectsBlock(bb.getId()) && !tr.getHandlers().isEmpty()) {
                                catchTarget = tr.getHandlers().get(0).getHandlerBlockId();
                                break;
                            }
                        }
                        if (catchTarget == null) {
                            throw new RuntimeException("未捕获的 THROW");
                        }
                        curIdx = blockIndex.get(catchTarget);
                        jumped = true;
                    }
                    case GOTO, GOTO_16, GOTO_32 -> {
                        curIdx = blockIndex.get(ins.getBranchTargetBlockId());
                        jumped = true;
                    }
                    case IF_EQZ -> { if (regs[r.get(0)] == 0) { curIdx = blockIndex.get(ins.getBranchTargetBlockId()); jumped = true; } }
                    case IF_NEZ -> { if (regs[r.get(0)] != 0) { curIdx = blockIndex.get(ins.getBranchTargetBlockId()); jumped = true; } }
                    case IF_LE -> { if (regs[r.get(0)] <= regs[r.get(1)]) { curIdx = blockIndex.get(ins.getBranchTargetBlockId()); jumped = true; } }
                    case IF_LT -> { if (regs[r.get(0)] < regs[r.get(1)]) { curIdx = blockIndex.get(ins.getBranchTargetBlockId()); jumped = true; } }
                    case IF_GE -> { if (regs[r.get(0)] >= regs[r.get(1)]) { curIdx = blockIndex.get(ins.getBranchTargetBlockId()); jumped = true; } }
                    case IF_GT -> { if (regs[r.get(0)] > regs[r.get(1)]) { curIdx = blockIndex.get(ins.getBranchTargetBlockId()); jumped = true; } }
                    case IF_EQ -> { if (regs[r.get(0)] == regs[r.get(1)]) { curIdx = blockIndex.get(ins.getBranchTargetBlockId()); jumped = true; } }
                    case IF_NE -> { if (regs[r.get(0)] != regs[r.get(1)]) { curIdx = blockIndex.get(ins.getBranchTargetBlockId()); jumped = true; } }
                    case PACKED_SWITCH, SPARSE_SWITCH -> {
                        int key = regs[r.get(0)];
                        for (SwitchCaseEntry sc : ins.getSwitchCases()) {
                            if (sc.getKey() == key) {
                                curIdx = blockIndex.get(sc.getTargetBlockId());
                                jumped = true;
                                break;
                            }
                        }
                    }
                    case RETURN -> {
                        return regs[r.get(0)];
                    }
                    default -> throw new UnsupportedOperationException("解释器未支持指令：" + op);
                }
                if (jumped) {
                    break;
                }
            }
            if (!jumped) {
                curIdx++;
            }
        }
        throw new IllegalStateException("方法未正常返回：" + method.getSignature());
    }

    private static MethodIR findMethod(ApplicationIR app, String clsType, String methodName) {
        for (ClassIR c : app.getClasses()) {
            if (c.getType().equals(clsType)) {
                for (MethodIR m : c.getMethods()) {
                    if (m.getName().equals(methodName)) {
                        return m;
                    }
                }
            }
        }
        throw new IllegalArgumentException("未找到方法：" + clsType + "->" + methodName);
    }

    private static ObfuscationConfig singlePassConfig(String passName) {
        PassOption on = PassOption.enabled(1.0, 2);
        PassOption off = PassOption.disabled();
        PassesConfig passes = new PassesConfig(
                MethodSplittingPass.NAME.equals(passName) ? on : off,
                MethodMergingPass.NAME.equals(passName) ? on : off,
                MethodCallObfuscationPass.NAME.equals(passName) ? PassOption.enabled(1.0, 2, "TRAMPOLINE") : off,
                DataFlowObfuscationPass.NAME.equals(passName) ? on : off,
                MbaObfuscationPass.NAME.equals(passName) ? on : off,
                InstructionSubstitutionPass.PASS_NAME.equals(passName) ? on : off,
                OpaquePredicatePass.PASS_NAME.equals(passName) ? on : off,
                ControlFlowFlatteningPass.PASS_NAME.equals(passName) ? PassOption.enabled(1.0, 1, "PACKED") : off,
                ExceptionControlFlowPass.PASS_NAME.equals(passName) ? on : off,
                RegisterObfuscationPass.PASS_NAME.equals(passName) ? on : off
        );
        return ObfuscationConfig.builder().passes(passes).seed(20261228L).build();
    }

    private static ObfuscationConfig allPassesEnabledConfig() {
        PassOption on = PassOption.enabled(1.0, 1);
        PassesConfig passes = new PassesConfig(
                on, on, PassOption.enabled(1.0, 1, "TRAMPOLINE"),
                on, on, on, on, PassOption.enabled(1.0, 1, "PACKED"), on, on
        );
        return ObfuscationConfig.builder().passes(passes).seed(20261228L).build();
    }
}
