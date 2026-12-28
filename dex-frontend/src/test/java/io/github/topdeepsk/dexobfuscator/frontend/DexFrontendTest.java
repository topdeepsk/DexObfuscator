package io.github.topdeepsk.dexobfuscator.frontend;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction23x;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * dex-frontend 单 DEX / MultiDex 加载、引用索引、范围过滤与原样往返测试。
 */
class DexFrontendTest {

    @Test
    void testSingleDexLoadFilterIndexAndIdentityRoundTrip(@TempDir Path tempDir) throws Exception {
        Path inputDex = tempDir.resolve("input.dex");
        Path outputDex = tempDir.resolve("output.dex");

        DexPool pool = new DexPool(Opcodes.forApi(21));
        MethodImplementationBuilder builder = new MethodImplementationBuilder(3);
        builder.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 1, 2));
        builder.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));

        ImmutableMethod addMethod = new ImmutableMethod(
                "Lcom/example/Calc;",
                "add",
                List.of(
                        new ImmutableMethodParameter("I", null, "a"),
                        new ImmutableMethodParameter("I", null, "b")
                ),
                "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null,
                null,
                builder.getMethodImplementation()
        );
        ImmutableClassDef calcClass = new ImmutableClassDef(
                "Lcom/example/Calc;",
                AccessFlags.PUBLIC.getValue(),
                "Ljava/lang/Object;",
                null,
                "Calc.java",
                null,
                null,
                List.of(addMethod)
        );
        ImmutableClassDef androidStub = new ImmutableClassDef(
                "Landroid/app/Stub;",
                AccessFlags.PUBLIC.getValue(),
                "Ljava/lang/Object;",
                null,
                "Stub.java",
                null,
                null,
                List.of()
        );
        pool.internClass(calcClass);
        pool.internClass(androidStub);
        pool.writeTo(new FileDataStore(inputDex.toFile()));

        DiagnosticCollector diagnostics = new DiagnosticCollector();
        DexApplication app = MultiDexLoader.load(inputDex, diagnostics);
        assertFalse(app.isMultiDex());
        assertEquals(2, app.getTotalClassCount());
        assertEquals(1, app.getTotalMethodCount());

        DexReferenceIndex index = DexReferenceIndex.build(app);
        assertTrue(index.isDefinedClass("Lcom/example/Calc;"));
        assertTrue(index.getDefinedMethods().containsKey("Lcom/example/Calc;->add(II)I"));

        ScopeFilter filter = new ScopeFilter(ObfuscationConfig.FilterConfig.defaultConfig());
        DexClassInfo calcInfo = app.findClass("Lcom/example/Calc;");
        DexClassInfo androidInfo = app.findClass("Landroid/app/Stub;");
        assertNotNull(calcInfo);
        assertTrue(filter.shouldProcessClass(calcInfo));
        assertFalse(filter.shouldProcessClass(androidInfo), "默认配置应自动排除 android.* 系统类");

        // 执行原样往返写出并重新加载核对
        List<Path> written = DexRoundTripWriter.writeIdentity(app, outputDex, 21);
        assertEquals(1, written.size());
        DexApplication reloaded = MultiDexLoader.load(outputDex, diagnostics);
        assertEquals(app.getTotalClassCount(), reloaded.getTotalClassCount());
        assertEquals(app.getTotalMethodCount(), reloaded.getTotalMethodCount());
        assertEquals(app.getTotalInstructionCount(), reloaded.getTotalInstructionCount());
    }

    @Test
    void testMultiDexDirectoryNaturalOrderLoading(@TempDir Path tempDir) throws Exception {
        Path dexDir = tempDir.resolve("multidex_in");
        dexDir.toFile().mkdirs();
        writeSingleClassDex(dexDir.resolve("classes.dex"), "Lcom/example/Main;");
        writeSingleClassDex(dexDir.resolve("classes2.dex"), "Lcom/example/Second;");
        writeSingleClassDex(dexDir.resolve("classes10.dex"), "Lcom/example/Tenth;");

        DexApplication app = MultiDexLoader.load(dexDir, new DiagnosticCollector());
        assertTrue(app.isMultiDex());
        assertEquals(3, app.getUnits().size());
        assertEquals("classes.dex", app.getUnits().get(0).getEntryName());
        assertEquals("classes2.dex", app.getUnits().get(1).getEntryName());
        assertEquals("classes10.dex", app.getUnits().get(2).getEntryName());

        Path outDir = tempDir.resolve("multidex_out");
        List<Path> written = DexRoundTripWriter.writeIdentity(app, outDir, 21);
        assertEquals(3, written.size());
        DexApplication reloaded = MultiDexLoader.load(outDir, new DiagnosticCollector());
        assertEquals(Set.of("Lcom/example/Main;", "Lcom/example/Second;", "Lcom/example/Tenth;"),
                DexReferenceIndex.build(reloaded).getDefinedClasses().keySet());
    }

    private static void writeSingleClassDex(Path target, String typeDescriptor) throws Exception {
        DexPool pool = new DexPool(Opcodes.forApi(21));
        pool.internClass(new ImmutableClassDef(
                typeDescriptor,
                AccessFlags.PUBLIC.getValue(),
                "Ljava/lang/Object;",
                null,
                null,
                null,
                null,
                List.of()
        ));
        pool.writeTo(new FileDataStore(target.toFile()));
    }
}
