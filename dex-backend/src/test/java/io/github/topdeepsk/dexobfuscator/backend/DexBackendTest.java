package io.github.topdeepsk.dexobfuscator.backend;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction23x;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import io.github.topdeepsk.dexobfuscator.backend.emit.DexEmitter;
import io.github.topdeepsk.dexobfuscator.backend.emit.DexOutputWriter;
import io.github.topdeepsk.dexobfuscator.backend.emit.InstructionLegalizer;
import io.github.topdeepsk.dexobfuscator.backend.multidex.MultiDexApplication;
import io.github.topdeepsk.dexobfuscator.backend.multidex.MultiDexSplitter;
import io.github.topdeepsk.dexobfuscator.backend.regalloc.LinearScanAllocator;
import io.github.topdeepsk.dexobfuscator.backend.regalloc.RegisterAllocator;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.frontend.DexApplication;
import io.github.topdeepsk.dexobfuscator.frontend.DexLoader;
import io.github.topdeepsk.dexobfuscator.frontend.DexUnit;
import io.github.topdeepsk.dexobfuscator.frontend.MultiDexLoader;
import io.github.topdeepsk.dexobfuscator.ir.IRBuilder;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * dex-backend 寄存器分配、指令合法化、完整 IR 往返与 MultiDex 自动分包单元测试。
 */
class DexBackendTest {

    @Test
    void testFullIRRoundTripAndLinearScanAllocator(@TempDir Path tempDir) {
        MethodImplementationBuilder mb = new MethodImplementationBuilder(5);
        Label target = mb.getLabel("target");
        mb.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 7));
        mb.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 1, 3, 4));
        mb.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 2, 1, 0));
        mb.addLabel("target");
        mb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 2));

        ImmutableMethod m = new ImmutableMethod(
                "Lcom/demo/BackendTest;", "calc",
                List.of(new ImmutableMethodParameter("I", null, "a"), new ImmutableMethodParameter("I", null, "b")),
                "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, mb.getMethodImplementation()
        );
        ImmutableClassDef cls = new ImmutableClassDef(
                "Lcom/demo/BackendTest;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                null, "BackendTest.java", null, null, List.of(m)
        );
        DexUnit unit = DexLoader.wrapDexFile(new ImmutableDexFile(Opcodes.forApi(21), List.of(cls)), null, "classes.dex", 0L, null);
        DexApplication app = new DexApplication(null, false, List.of(unit));
        ApplicationIR appIR = IRBuilder.build(app, null);

        // 验证 LinearScan 分配后参数严格末尾对齐
        MethodIR methodCopy = appIR.findClass("Lcom/demo/BackendTest;").getMethods().get(0).deepCopy();
        RegisterAllocator.AllocationResult alloc = new LinearScanAllocator().allocate(methodCopy);
        assertTrue(alloc.getParameterLayout().isValidTailAligned());

        // 执行完整 IR -> DEX 发射并回读校验
        Path outDex = tempDir.resolve("roundtrip.dex");
        ObfuscationConfig cfg = ObfuscationConfig.defaultConfig().toBuilder()
                .registerAllocationMode(ObfuscationConfig.RegisterAllocationMode.LINEAR_SCAN)
                .build();
        List<Path> written = DexOutputWriter.writeApplication(appIR, outDex, cfg, null);
        assertEquals(1, written.size());

        DexApplication reloaded = MultiDexLoader.load(outDex, new DiagnosticCollector());
        assertEquals(1, reloaded.getTotalClassCount());
        assertEquals(1, reloaded.getTotalMethodCount());
    }

    @Test
    void testHighRegisterOverflowLegalizationAndEmission(@TempDir Path tempDir) {
        // 构造超过 16 个寄存器的场景（v18、v19 参与 4-bit add-int/2addr 与 if-eq）
        MethodIR method = new MethodIR(
                "Lcom/demo/HighRegs;", "compute",
                List.of("I", "I"), List.of(), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, 20, 2
        );
        BasicBlock b0 = method.createBasicBlock();
        b0.setEntry(true);
        BasicBlock b1 = method.createBasicBlock();
        BasicBlock b2 = method.createBasicBlock();

        // 参数在 v18, v19
        b0.addInstruction(InstructionIR.simple(Opcode.ADD_INT_2ADDR, 18, 19));
        b0.addInstruction(InstructionIR.branchIf(Opcode.IF_EQ, b2.getId(), 18, 19));
        b1.addInstruction(InstructionIR.constInt(17, 42));
        b1.addInstruction(InstructionIR.simple(Opcode.RETURN, 17));
        b2.addInstruction(InstructionIR.simple(Opcode.RETURN, 18));

        InstructionLegalizer.legalize(method);

        ClassIR classIR = new ClassIR("Lcom/demo/HighRegs;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                List.of(), null, null, List.of(), null);
        classIR.getMethods().add(method);
        ApplicationIR appIR = new ApplicationIR(null, new io.github.topdeepsk.dexobfuscator.frontend.DexVersionInfo(35, 21, false, false, false));
        appIR.addClass(classIR);

        Path outDex = tempDir.resolve("high_regs.dex");
        DexOutputWriter.writeApplication(appIR, outDex, ObfuscationConfig.defaultConfig(), null);
        DexApplication reloaded = MultiDexLoader.load(outDex, new DiagnosticCollector());
        assertEquals(1, reloaded.getTotalMethodCount());
    }

    @Test
    void testMultiDexAutomaticSplittingPreservesAllClasses(@TempDir Path tempDir) {
        ApplicationIR appIR = new ApplicationIR(null, new io.github.topdeepsk.dexobfuscator.frontend.DexVersionInfo(35, 21, false, false, false));
        for (int i = 0; i < 6; i++) {
            ClassIR cls = new ClassIR("Lcom/demo/SplitCls" + i + ";", AccessFlags.PUBLIC.getValue(),
                    "Ljava/lang/Object;", List.of(), null, null, List.of(), null);
            for (int m = 0; m < 4; m++) {
                MethodIR method = new MethodIR(
                        cls.getType(), "m" + m, List.of(), List.of(), "V",
                        AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                        null, null, 1, 0
                );
                BasicBlock bb = method.createBasicBlock();
                bb.setEntry(true);
                bb.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
                cls.getMethods().add(method);
            }
            appIR.addClass(cls);
        }

        // 将单 DEX 方法数上限设为 10（强制触发 MultiDex 分包，验证全部 6 个类无一丢失）
        ObfuscationConfig cfg = ObfuscationConfig.defaultConfig().toBuilder()
                .multiDex(new ObfuscationConfig.MultiDexConfig(true, 10, 65535, 65535, 65535, List.of("com.demo.SplitCls0")))
                .build();
        var emitted = DexEmitter.emitClasses(appIR, cfg);
        MultiDexApplication split = MultiDexSplitter.split(emitted, Opcodes.forApi(21), cfg.getMultiDex());
        assertTrue(split.isMultiDex(), "超出方法上限后应自动分包至多个 DEX");
        assertEquals(6, split.getTotalClassCount(), "分包过程绝不允许丢失任何类");
        assertEquals("Lcom/demo/SplitCls0;", split.getPartitions().get(0).getClasses().get(0).getType());

        Path outDir = tempDir.resolve("split_out");
        List<Path> files = DexOutputWriter.writeApplication(appIR, outDir, cfg, null);
        assertTrue(files.size() >= 2);
        DexApplication reloaded = MultiDexLoader.load(outDir, new DiagnosticCollector());
        assertEquals(6, reloaded.getTotalClassCount());
        assertEquals(24, reloaded.getTotalMethodCount());
    }
}
