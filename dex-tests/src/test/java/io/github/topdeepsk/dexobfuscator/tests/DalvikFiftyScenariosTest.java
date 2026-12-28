package io.github.topdeepsk.dexobfuscator.tests;

import io.github.topdeepsk.dexobfuscator.backend.emit.DexOutputWriter;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.frontend.DexApplication;
import io.github.topdeepsk.dexobfuscator.frontend.MultiDexLoader;
import io.github.topdeepsk.dexobfuscator.ir.IRBuilder;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.verifier.DexVerifier;
import io.github.topdeepsk.dexobfuscator.verifier.VerificationResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 50 类 Dalvik 场景端到端解析、验证、回写与 MultiDex 分包测试套件。
 */
final class DalvikFiftyScenariosTest {

    @Test
    void testAll50ScenariosLoadVerifyAndRoundtrip(@TempDir Path tempDir) throws Exception {
        Path inputDex = TestDexFactory.createComprehensive50ScenarioDex(tempDir.resolve("input_50.dex"));
        Path outputDex = tempDir.resolve("roundtrip_50.dex");

        // 1. 前端加载与静态验证（开启 SSA 校验）
        VerificationResult inputVerify = DexVerifier.verifyPath(inputDex, true);
        assertTrue(inputVerify.isStaticVerificationPassed(),
                "50 场景基准 DEX 静态验证应通过：" + inputVerify.getDiagnostics().getItems());
        assertFalse(inputVerify.isArtRuntimeVerified(), "静态验证不得冒充 ART 真机校验");
        assertEquals(3, inputVerify.getCheckedClassCount(), "应包含接口、主测试类与子类共 3 个类");
        assertTrue(inputVerify.getCheckedMethodCount() >= 30, "应覆盖全部 50 类场景方法");

        // 2. 零混淆回写并二次加载静态验证
        DiagnosticCollector diagnostics = new DiagnosticCollector();
        DexApplication app = MultiDexLoader.load(inputDex, diagnostics);
        ApplicationIR appIR = IRBuilder.build(app, diagnostics);
        List<Path> written = DexOutputWriter.writeApplication(appIR, outputDex, ObfuscationConfig.defaultConfig(), null);
        assertEquals(1, written.size());
        assertTrue(Files.exists(outputDex));

        VerificationResult outVerify = DexVerifier.verifyPath(outputDex, true);
        assertTrue(outVerify.isStaticVerificationPassed(),
                "50 场景回写 DEX 静态验证应通过：" + outVerify.getDiagnostics().getItems());
    }

    @Test
    void testMultiDexOverflowSplitScenario43(@TempDir Path tempDir) throws Exception {
        Path inputDex = TestDexFactory.createComprehensive50ScenarioDex(tempDir.resolve("multi_in.dex"));
        Path outDir = tempDir.resolve("multidex_out");

        // 将单 DEX 最大方法引用阈值压低至 15，强制触发 MultiDex 自动分包（场景 43）
        ObfuscationConfig config = ObfuscationConfig.builder()
                .multiDex(new ObfuscationConfig.MultiDexConfig(true, 15, 65536, 65536, 65536, List.of()))
                .build();

        DiagnosticCollector diagnostics = new DiagnosticCollector();
        ApplicationIR appIR = IRBuilder.build(MultiDexLoader.load(inputDex, diagnostics), diagnostics);
        List<Path> written = DexOutputWriter.writeApplication(appIR, outDir, config, null);

        assertTrue(written.size() >= 2, "压低方法引用上限后应自动分包为多个 DEX，实际=" + written.size());
        VerificationResult verify = DexVerifier.verifyPath(outDir, false);
        assertTrue(verify.isStaticVerificationPassed(),
                "MultiDex 分包目录静态验证应通过：" + verify.getDiagnostics().getItems());
    }
}
