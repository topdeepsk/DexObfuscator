package io.github.topdeepsk.dexobfuscator.transform;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.frontend.DexVersionInfo;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.transform.framework.MethodPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassManager;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassStatistics;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;
import io.github.topdeepsk.dexobfuscator.transform.primitives.AffineCodec;
import io.github.topdeepsk.dexobfuscator.transform.primitives.CryptoPrimitives;
import io.github.topdeepsk.dexobfuscator.transform.primitives.MbaEngine;
import io.github.topdeepsk.dexobfuscator.transform.primitives.OpaquePredicateGen;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 阶段 8 基础设施测试：验证数学原语等价性、合成注入器与 PassManager 沙箱自动回滚机制。
 */
class DexTransformStage8Test {

    @Test
    void testMbaIdentitiesBoundaryEquivalence() {
        int[] intBoundaries = {0, 1, -1, 2, -2, Integer.MIN_VALUE, Integer.MAX_VALUE, 0x55555555, 0xAAAAAAAA, 123456789};
        for (int x : intBoundaries) {
            for (int y : intBoundaries) {
                for (int v = 0; v < 4; v++) {
                    assertEquals(x + y, MbaEngine.evalInt32Variant(MbaEngine.BinaryOp.ADD, v, x, y));
                    assertEquals(x - y, MbaEngine.evalInt32Variant(MbaEngine.BinaryOp.SUB, v, x, y));
                    assertEquals(x ^ y, MbaEngine.evalInt32Variant(MbaEngine.BinaryOp.XOR, v, x, y));
                    assertEquals(x & y, MbaEngine.evalInt32Variant(MbaEngine.BinaryOp.AND, v, x, y));
                    assertEquals(x | y, MbaEngine.evalInt32Variant(MbaEngine.BinaryOp.OR, v, x, y));
                }
            }
        }

        long[] longBoundaries = {0L, 1L, -1L, Long.MIN_VALUE, Long.MAX_VALUE, 0x5555555555555555L, -987654321012345L};
        for (long x : longBoundaries) {
            for (long y : longBoundaries) {
                for (int v = 0; v < 3; v++) {
                    assertEquals(x + y, MbaEngine.evalLong64Variant(MbaEngine.BinaryOp.ADD, v, x, y));
                    assertEquals(x - y, MbaEngine.evalLong64Variant(MbaEngine.BinaryOp.SUB, v, x, y));
                    assertEquals(x ^ y, MbaEngine.evalLong64Variant(MbaEngine.BinaryOp.XOR, v, x, y));
                    assertEquals(x & y, MbaEngine.evalLong64Variant(MbaEngine.BinaryOp.AND, v, x, y));
                    assertEquals(x | y, MbaEngine.evalLong64Variant(MbaEngine.BinaryOp.OR, v, x, y));
                }
            }
        }
    }

    @Test
    void testAffineCodecAndCryptoAndOpaquePredicates() {
        DeterministicRandom rng = new DeterministicRandom(20261228L);
        for (int i = 0; i < 64; i++) {
            int a32 = rng.nextOddMultiplier32();
            int b32 = rng.nextInt();
            int x32 = rng.nextInt();
            assertEquals(1, a32 * AffineCodec.modInverse32(a32));
            assertEquals(x32, AffineCodec.decode32(AffineCodec.encode32(x32, a32, b32), a32, b32));

            long a64 = rng.nextLong() | 1L;
            long b64 = rng.nextLong();
            long x64 = rng.nextLong();
            assertEquals(1L, a64 * AffineCodec.modInverse64(a64));
            assertEquals(x64, AffineCodec.decode64(AffineCodec.encode64(x64, a64, b64), a64, b64));

            for (int v = 0; v < 4; v++) {
                assertTrue(OpaquePredicateGen.evalAlwaysTrueInt32(v, x32));
            }
            assertTrue(OpaquePredicateGen.evalAlwaysTrueLong64(x64));
        }

        // 边界值验证
        assertTrue(OpaquePredicateGen.evalAlwaysTrueInt32(0, Integer.MAX_VALUE));
        assertTrue(OpaquePredicateGen.evalAlwaysTrueInt32(0, Integer.MIN_VALUE));
        assertTrue(OpaquePredicateGen.evalAlwaysTrueLong64(Long.MAX_VALUE));
        assertTrue(OpaquePredicateGen.evalAlwaysTrueLong64(Long.MIN_VALUE));

        String sample = "DexObfuscator 简体中文测试 12345 !@#";
        String enc = CryptoPrimitives.encryptString(sample, 0x13579BDF);
        assertNotEquals(sample, enc);
        assertEquals(sample, CryptoPrimitives.decryptString(enc, 0x13579BDF));

        byte[] raw = {0, 1, -1, 127, -128, 42, 99};
        assertArrayEquals(raw, CryptoPrimitives.decryptBytes(CryptoPrimitives.encryptBytes(raw, 0x2468ACE1), 0x2468ACE1));

        // 校验 StringVault 全部 4 套异构流密码（含 ASCII、简体中文、Emoji 代理项与单字符边界）
        String[] vaultSamples = {"a", "av01", "H.265 / HEVC", "DexObfuscator 简体中文密文池 🚀🔥", "\u0000\uFFFFtest"};
        for (int variant = 0; variant < 4; variant++) {
            for (String s : vaultSamples) {
                int k = 0x5A3C96E1 ^ (variant * 0x1020304);
                int salt = 0x7F4A7C15 + variant * 997;
                short[] encChars = CryptoPrimitives.encryptVaultChars(s, variant, k, salt);
                assertEquals(s, CryptoPrimitives.decryptVaultChars(encChars, 0, encChars.length, variant, k, salt),
                        "StringVault 流密码变体 v" + variant + " 加解密必须逐字符无损等价");
            }
        }
    }

    @Test
    void testPassManagerSandboxRollbackOnVerificationFailure() {
        ApplicationIR app = new ApplicationIR(null, new DexVersionInfo(35, 21, false, false, false));
        ClassIR cls = new ClassIR("Lcom/demo/SandboxTest;", AccessFlags.PUBLIC.getValue(),
                "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(), null);
        MethodIR m = new MethodIR("Lcom/demo/SandboxTest;", "foo", List.of("I"), List.of(), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(), Set.of(), null, 1, 1);
        BasicBlock bb = m.createBasicBlock();
        bb.setEntry(true);
        bb.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));
        cls.getMethods().add(m);
        app.addClass(cls);

        // 构造一个故意破坏 CFG（插入非法分支目标）的故障 Pass
        MethodPass brokenPass = new MethodPass() {
            @Override
            public String getName() {
                return "broken-test-pass";
            }

            @Override
            public String getDescription() {
                return "故意制造非法跳转用于验证沙箱自动回滚";
            }

            @Override
            public PassConfiguration getConfiguration(ObfuscationConfig config) {
                return new PassConfiguration(ObfuscationConfig.PassOption.enabled(1.0, 1));
            }

            @Override
            public PassResult runOnMethod(ClassIR classIR, MethodIR methodIR, PassContext context) {
                methodIR.getBasicBlocks().get(0).getInstructions().set(0, InstructionIR.gotoBlock(9999));
                return PassResult.changed(1, PreservedAnalyses.none(), "破坏性修改");
            }
        };

        DiagnosticCollector diagnostics = new DiagnosticCollector();
        PassContext ctx = new PassContext(ObfuscationConfig.defaultConfig(), app, diagnostics);
        PassManager pm = new PassManager().addPass(brokenPass);
        List<PassStatistics> stats = pm.runAll(ctx);

        assertEquals(1, stats.get(0).getRolledBackMethods());
        assertEquals(0, stats.get(0).getModifiedMethods());
        // 原方法必须毫发无损地保留 RETURN
        assertEquals(Opcode.RETURN, cls.getMethods().get(0).getBasicBlocks().get(0).getInstructions().get(0).getOpcode());
    }
}
