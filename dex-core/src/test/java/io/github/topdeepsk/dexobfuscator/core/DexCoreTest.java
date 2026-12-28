package io.github.topdeepsk.dexobfuscator.core;

import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfigLoader;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticSeverity;
import io.github.topdeepsk.dexobfuscator.core.exception.ConfigException;
import io.github.topdeepsk.dexobfuscator.core.exception.DexObfuscatorException;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.core.util.AtomicFileWriter;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * dex-core 核心工具、配置、诊断与随机源单元测试。
 */
class DexCoreTest {

    @Test
    void testDeterministicRandomReproducibility() {
        DeterministicRandom r1 = new DeterministicRandom(123456789L).derive("pass:mba:foo");
        DeterministicRandom r2 = new DeterministicRandom(123456789L).derive("pass:mba:foo");
        for (int i = 0; i < 64; i++) {
            assertEquals(r1.nextLong(), r2.nextLong(), "相同种子与作用域必须产出一致序列");
        }
        int odd = r1.nextOddMultiplier32();
        assertEquals(1, odd & 1, "32 位奇数乘数最低位必须为 1");
    }

    @Test
    void testDexTypeUtilsCalculations() {
        assertTrue(DexTypeUtils.isWideType("J"));
        assertTrue(DexTypeUtils.isWideType("D"));
        assertFalse(DexTypeUtils.isWideType("I"));
        assertEquals(2, DexTypeUtils.registerWidth("J"));
        assertEquals(1, DexTypeUtils.registerWidth("Ljava/lang/String;"));
        assertEquals(0, DexTypeUtils.registerWidth("V"));
        assertEquals("com.demo.App", DexTypeUtils.descriptorToJavaName("Lcom/demo/App;"));
        assertEquals("Lcom/demo/App;", DexTypeUtils.javaNameToDescriptor("com.demo.App"));
        assertEquals("com.demo", DexTypeUtils.extractPackageName("Lcom/demo/App;"));
        assertEquals(5, DexTypeUtils.calculateParameterRegisterCount(false, List.of("I", "J", "Ljava/lang/String;")));
        assertEquals(List.of("I", "[Ljava/lang/String;", "D"), DexTypeUtils.parseParameterDescriptors("(I[Ljava/lang/String;D)V"));
    }

    @Test
    void testConfigJsonRoundTripAndValidation() {
        ObfuscationConfig original = ObfuscationConfig.defaultConfig().toBuilder()
                .minSdk(26)
                .seed(99999L)
                .dryRun(true)
                .build();
        String json = ObfuscationConfigLoader.toJson(original);
        ObfuscationConfig parsed = ObfuscationConfigLoader.fromJson(json);
        assertEquals(26, parsed.getMinSdk());
        assertEquals(99999L, parsed.getSeed());
        assertTrue(parsed.isDryRun());
        assertTrue(parsed.getPasses().getMbaObfuscation().isEnabled());

        assertThrows(ConfigException.class, () -> ObfuscationConfigLoader.fromJson("{\"minSdk\": 19}"));
    }

    @Test
    void testDiagnosticCollectorChineseFormatting() {
        DiagnosticCollector collector = new DiagnosticCollector();
        collector.info("核心", "CORE_OK", "初始化完成");
        collector.warning("分析", "TYPE_WARN", "缺失外部类，执行保守合并", "Lcom/demo/A;", "Lcom/demo/A;->run()V");
        collector.error("验证", "REG_ERR", "寄存器越界", "Lcom/demo/A;", "Lcom/demo/A;->run()V", 16, "v18 超过 4-bit 编码上限");
        assertTrue(collector.hasErrors());
        assertEquals(1, collector.countBySeverity(DiagnosticSeverity.ERROR));
        assertTrue(collector.formatErrorLog().contains("偏移=0x10"));
        assertTrue(collector.formatSummary().contains("错误 1 条"));
    }

    @Test
    void testAtomicFileWriterProtectsInput(@TempDir Path tempDir) throws Exception {
        Path input = tempDir.resolve("in.dex");
        Path output = tempDir.resolve("out.dex");
        Files.writeString(input, "原始只读内容", StandardCharsets.UTF_8);

        assertThrows(DexObfuscatorException.class, () -> AtomicFileWriter.ensureNotOverwritingInput(input, input));
        AtomicFileWriter.writeAtomically(
                output,
                tmp -> Files.writeString(tmp, "新写出内容", StandardCharsets.UTF_8),
                tmp -> assertTrue(Files.size(tmp) > 0)
        );
        assertEquals("新写出内容", Files.readString(output, StandardCharsets.UTF_8));
    }
}
