package io.github.topdeepsk.dexobfuscator.verifier;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.frontend.DexVersionInfo;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * dex-verifier 独立静态验证器测试（验证合法方法通过、非法方法被准确拦截，且明确区分 ART 真机校验）。
 */
class DexVerifierTest {

    @Test
    void testValidMethodPassesAndDistinguishesArtVerification() {
        MethodIR method = new MethodIR(
                "Lcom/demo/VerDemo;", "add",
                List.of("I", "I"), List.of(), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, 3, 2
        );
        BasicBlock b0 = method.createBasicBlock();
        b0.setEntry(true);
        b0.addInstruction(InstructionIR.simple(Opcode.ADD_INT, 0, 1, 2));
        b0.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));

        ClassIR cls = new ClassIR("Lcom/demo/VerDemo;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                List.of(), null, null, List.of(), null);
        cls.getMethods().add(method);
        ApplicationIR app = new ApplicationIR(null, new DexVersionInfo(35, 21, false, false, false));
        app.addClass(cls);

        VerificationResult res = DexVerifier.verifyApplicationIR(app, null, true, new DiagnosticCollector());
        assertTrue(res.isStaticVerificationPassed(), () -> res.getDiagnostics().formatErrorLog());
        assertFalse(res.isArtRuntimeVerified(), "自研静态验证绝不可混同于 Android ART 真机校验");
        assertTrue(res.formatChineseSummary().contains("ART 真机校验状态：未执行"));
    }

    @Test
    void testInvalidMoveExceptionPositionAndUnbalancedMonitorCaught() {
        MethodIR bad = new MethodIR(
                "Lcom/demo/BadVer;", "broken",
                List.of("Ljava/lang/Object;"), List.of(), "V",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, null, 2, 1
        );
        BasicBlock b0 = bad.createBasicBlock();
        b0.setEntry(true);
        b0.addInstruction(InstructionIR.simple(Opcode.MONITOR_ENTER, 1));
        b0.addInstruction(InstructionIR.simple(Opcode.MOVE_EXCEPTION, 0));
        b0.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));

        DiagnosticCollector diag = new DiagnosticCollector();
        boolean ok = IRVerifier.verifyMethod(bad, null, diag);
        assertFalse(ok, "存在非法 move-exception 与未释放 monitor-enter 的方法必须被验证器拦截");
        assertTrue(diag.hasErrors());
    }
}
