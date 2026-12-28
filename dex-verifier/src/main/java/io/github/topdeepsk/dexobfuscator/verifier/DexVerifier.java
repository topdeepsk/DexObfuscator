package io.github.topdeepsk.dexobfuscator.verifier;

import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalyzer;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.frontend.DexApplication;
import io.github.topdeepsk.dexobfuscator.frontend.MultiDexLoader;
import io.github.topdeepsk.dexobfuscator.ir.IRBuilder;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.nio.file.Path;

/**
 * 顶层独立静态 DEX 验证器：对单 DEX、MultiDex 目录或内存 ApplicationIR 执行全量静态校验，
 * 并显式报告静态验证结论（不混同于 Android ART 真机校验）。
 */
public final class DexVerifier {

    private DexVerifier() {
    }

    /**
     * 对磁盘上的单 DEX 文件或 MultiDex 目录执行完整静态验证。
     */
    public static VerificationResult verifyPath(Path dexPath, boolean checkSsa) {
        DiagnosticCollector diagnostics = new DiagnosticCollector();
        DexApplication app = MultiDexLoader.load(dexPath, diagnostics);
        return verifyApplication(app, checkSsa, diagnostics);
    }

    /**
     * 对已加载的 DexApplication 执行完整静态验证。
     */
    public static VerificationResult verifyApplication(DexApplication app, boolean checkSsa, DiagnosticCollector diagnostics) {
        DiagnosticCollector collector = diagnostics != null ? diagnostics : new DiagnosticCollector();
        ApplicationIR appIR = IRBuilder.build(app, collector);
        return verifyApplicationIR(appIR, new TypeAnalyzer(app), checkSsa, collector);
    }

    /**
     * 对内存中的 ApplicationIR 执行全量静态验证。
     */
    public static VerificationResult verifyApplicationIR(
            ApplicationIR appIR,
            TypeAnalyzer typeAnalyzer,
            boolean checkSsa,
            DiagnosticCollector diagnostics
    ) {
        DiagnosticCollector collector = diagnostics != null ? diagnostics : new DiagnosticCollector();
        TypeAnalyzer ta = typeAnalyzer != null ? typeAnalyzer : new TypeAnalyzer(appIR.getSourceApplication());
        boolean allOk = true;
        int classCount = 0;
        int methodCount = 0;

        for (ClassIR cls : appIR.getClasses()) {
            classCount++;
            if (!ReferenceVerifier.isValidDescriptor(cls.getType())) {
                allOk = false;
                collector.error("验证", "VER_BAD_CLASS_DESC", "非法类描述符：" + cls.getType(), cls.getType(), null, null, null);
            }
            for (MethodIR method : cls.getMethods()) {
                methodCount++;
                allOk &= MethodVerifier.verify(method, ta, checkSsa, collector);
            }
        }
        return new VerificationResult(allOk && !collector.hasErrors(), classCount, methodCount, collector);
    }
}
