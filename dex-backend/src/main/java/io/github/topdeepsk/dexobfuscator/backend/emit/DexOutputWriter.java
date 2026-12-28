package io.github.topdeepsk.dexobfuscator.backend.emit;

import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import io.github.topdeepsk.dexobfuscator.backend.multidex.MultiDexApplication;
import io.github.topdeepsk.dexobfuscator.backend.multidex.MultiDexSplitter;
import io.github.topdeepsk.dexobfuscator.backend.multidex.MultiDexWriter;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;

import java.nio.file.Path;
import java.util.List;

/**
 * DEX 输出统一门面，串联 IR 发射、MultiDex 自动分包与原子写出校验。
 */
public final class DexOutputWriter {

    private DexOutputWriter() {
    }

    /**
     * 将 ApplicationIR 完整发射并原子写入目标路径。
     *
     * @param appIR      应用 IR
     * @param outputPath 输出文件或目录
     * @param config     配置对象
     * @param validator  提交前外部验证钩子（可空）
     * @return 写出的所有 DEX 文件路径
     */
    public static List<Path> writeApplication(
            ApplicationIR appIR,
            Path outputPath,
            ObfuscationConfig config,
            MultiDexWriter.DexFilePreCommitValidator validator
    ) {
        List<ClassDef> emittedClasses = DexEmitter.emitClasses(appIR, config);
        Opcodes opcodes = appIR.getVersionInfo().toOpcodes(config.getMinSdk());
        MultiDexApplication multiDex = MultiDexSplitter.split(emittedClasses, opcodes, config.getMultiDex());
        Path inputSource = appIR.getSourceApplication() != null ? appIR.getSourceApplication().getSourcePath() : null;
        return MultiDexWriter.write(multiDex, inputSource, outputPath, validator);
    }
}
