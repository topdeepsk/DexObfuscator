package io.github.topdeepsk.dexobfuscator.ir;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.SwitchLabelElement;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction23x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderPackedSwitchPayload;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.frontend.DexApplication;
import io.github.topdeepsk.dexobfuscator.frontend.DexLoader;
import io.github.topdeepsk.dexobfuscator.frontend.DexUnit;
import io.github.topdeepsk.dexobfuscator.ir.cfg.CFGExporter;
import io.github.topdeepsk.dexobfuscator.ir.cfg.CFGValidator;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.expr.BinaryExpression;
import io.github.topdeepsk.dexobfuscator.ir.expr.ConstantExpression;
import io.github.topdeepsk.dexobfuscator.ir.expr.Expression;
import io.github.topdeepsk.dexobfuscator.ir.expr.ExpressionEquivalenceChecker;
import io.github.topdeepsk.dexobfuscator.ir.expr.ExpressionEvaluator;
import io.github.topdeepsk.dexobfuscator.ir.expr.VariableExpression;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionClassifier;
import io.github.topdeepsk.dexobfuscator.ir.semantics.OpcodeInfo;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * dex-ir 指令语义模型、表达式求值、FusedInvoke、Payload 隔离与 CFG 导出单元测试。
 */
class DexIrTest {

    @Test
    void testInstructionClassifierNeverAssumesRegAIsAlwaysWrite() {
        OpcodeInfo aput = InstructionClassifier.classify(Opcode.APUT);
        assertFalse(aput.setsRegisterA(), "aput 的首寄存器是读取值而非写入目标");
        assertTrue(aput.readsRegisterA());

        OpcodeInfo iput = InstructionClassifier.classify(Opcode.IPUT_OBJECT);
        assertFalse(iput.setsRegisterA());
        assertTrue(iput.readsRegisterA());

        OpcodeInfo add2addr = InstructionClassifier.classify(Opcode.ADD_INT_2ADDR);
        assertTrue(add2addr.setsRegisterA());
        assertTrue(add2addr.readsRegisterA(), "2addr 指令同时读写 vA");

        OpcodeInfo addLong = InstructionClassifier.classify(Opcode.ADD_LONG);
        assertTrue(addLong.isRegisterAWide());
        assertTrue(addLong.isRegisterBWide());
        assertTrue(addLong.isRegisterCWide());

        InstructionClassifier.OpcodeCoverageReport report = InstructionClassifier.generateStandardCoverageReport();
        assertTrue(report.getCoveragePercent() > 95.0, "标准 Dalvik Opcode 覆盖率应高于 95%");
    }

    @Test
    void testExpressionEvaluatorAndMbaEquivalence() {
        VariableExpression x = new VariableExpression("x", Expression.ValueType.INT);
        VariableExpression y = new VariableExpression("y", Expression.ValueType.INT);

        // 验证恒等式：x + y == (x ^ y) + ((x & y) << 1)
        Expression orig = new BinaryExpression(BinaryExpression.Operator.ADD, x, y, Expression.ValueType.INT);
        Expression mba = new BinaryExpression(
                BinaryExpression.Operator.ADD,
                new BinaryExpression(BinaryExpression.Operator.XOR, x, y, Expression.ValueType.INT),
                new BinaryExpression(
                        BinaryExpression.Operator.SHL,
                        new BinaryExpression(BinaryExpression.Operator.AND, x, y, Expression.ValueType.INT),
                        ConstantExpression.ofInt(1),
                        Expression.ValueType.INT
                ),
                Expression.ValueType.INT
        );
        assertTrue(ExpressionEquivalenceChecker.areEquivalent(orig, mba, List.of("x", "y"), 200, 42L));

        // 校验除零异常语义
        Expression divZero = new BinaryExpression(BinaryExpression.Operator.DIV, x, ConstantExpression.ofInt(0), Expression.ValueType.INT);
        assertThrows(ArithmeticException.class, () -> ExpressionEvaluator.evaluate(divZero, Map.of("x", 10)));
    }

    @Test
    void testIRLiftFusedInvokeSwitchPayloadTryCatchAndExport() {
        MethodImplementationBuilder mb = new MethodImplementationBuilder(4);
        Label tryStart = mb.getLabel("tryStart");
        Label tryEnd = mb.getLabel("tryEnd");
        Label catchHandler = mb.getLabel("catchHandler");
        Label case0 = mb.getLabel("case0");
        Label case1 = mb.getLabel("case1");
        Label payloadLabel = mb.getLabel("switchPayload");

        mb.addLabel("tryStart");
        mb.addInstruction(new BuilderInstruction35c(
                Opcode.INVOKE_STATIC, 1, 3, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Math;", "abs", List.of("I"), "I")
        ));
        mb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        mb.addInstruction(new BuilderInstruction31t(Opcode.PACKED_SWITCH, 0, payloadLabel));
        mb.addLabel("tryEnd");
        mb.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 5));
        mb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));

        mb.addLabel("case0");
        mb.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 1, 0, 3));
        mb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));

        mb.addLabel("case1");
        mb.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 0, case0));
        mb.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 2));
        mb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));

        mb.addLabel("catchHandler");
        mb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 2));
        mb.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, -1));
        mb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));

        mb.addLabel("switchPayload");
        mb.addInstruction(new BuilderPackedSwitchPayload(0, List.of(case0, case1)));
        mb.addCatch("Ljava/lang/RuntimeException;", tryStart, tryEnd, catchHandler);

        ImmutableMethod method = new ImmutableMethod(
                "Lcom/demo/SwitchDemo;",
                "dispatch",
                List.of(new ImmutableMethodParameter("I", null, "x")),
                "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null,
                null,
                mb.getMethodImplementation()
        );
        ImmutableClassDef cls = new ImmutableClassDef(
                "Lcom/demo/SwitchDemo;",
                AccessFlags.PUBLIC.getValue(),
                "Ljava/lang/Object;",
                null,
                "SwitchDemo.java",
                null,
                null,
                List.of(method)
        );
        ImmutableDexFile dexFile = new ImmutableDexFile(Opcodes.forApi(21), List.of(cls));
        DiagnosticCollector diagnostics = new DiagnosticCollector();
        DexUnit unit = DexLoader.wrapDexFile(dexFile, null, "classes.dex", 0L, diagnostics);
        DexApplication app = new DexApplication(null, false, List.of(unit));

        ApplicationIR appIR = IRBuilder.build(app, diagnostics);
        MethodIR methodIR = appIR.findClass("Lcom/demo/SwitchDemo;").getMethods().get(0);

        // 1. 校验 FusedInvoke 原子绑定且无裸 move-result 暴露
        BasicBlock entry = methodIR.getBasicBlocks().get(0);
        InstructionIR invokeInstr = entry.getInstructions().get(0);
        assertEquals(Opcode.INVOKE_STATIC, invokeInstr.getOpcode());
        assertTrue(invokeInstr.hasFusedMoveResult(), "invoke-static 与紧随 move-result 必须融合为 FusedInvoke");
        assertEquals(0, invokeInstr.getFusedMoveResult().getResultRegister());

        // 2. 校验开关 Payload 已彻底剥离出基本块并挂载至 packed-switch 指令
        InstructionIR switchInstr = entry.getInstructions().get(1);
        assertEquals(Opcode.PACKED_SWITCH, switchInstr.getOpcode());
        assertEquals(2, switchInstr.getSwitchCases().size());

        // 3. 校验 CFG 与验证器通过
        assertTrue(CFGValidator.validate(methodIR, diagnostics), () -> diagnostics.formatErrorLog());
        ControlFlowGraph cfg = methodIR.getOrBuildCfg();
        assertNotNull(cfg);
        assertTrue(cfg.getAllEdges().stream().anyMatch(e -> e.isExceptionEdge()), "CFG 应包含异常控制流边");

        // 4. 校验深拷贝隔离性
        MethodIR copy = methodIR.deepCopy();
        int origCount = methodIR.getBasicBlocks().size();
        copy.createBasicBlock();
        assertEquals(origCount, methodIR.getBasicBlocks().size(), "修改深拷贝绝不能影响原始 MethodIR");

        // 5. 校验 DOT 与 JSON 导出
        String dot = CFGExporter.toDot(methodIR);
        String json = CFGExporter.toJson(methodIR);
        assertTrue(dot.contains("digraph") && dot.contains("SWITCH_CASE"));
        assertTrue(json.contains("methodSignature") && json.contains("EXCEPTION"));

        // 6. 校验 FusedInvoke 的寄存器读写集合同时包含调用入参读取与结果寄存器写入
        List<RegisterAccess> accesses = invokeInstr.getRegisterAccesses();
        assertTrue(accesses.stream().anyMatch(a -> a.isRead() && a.getRegister() == 3));
        assertTrue(accesses.stream().anyMatch(a -> a.isWrite() && a.getRegister() == 0));
    }
}
