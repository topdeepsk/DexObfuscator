package io.github.topdeepsk.dexobfuscator.backend.emit;

import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.util.ChineseLogger;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.ArrayList;
import java.util.List;

/**
 * 应用级 DEX 发射器，将 ApplicationIR 完整转换为 dexlib2 ClassDef 集合。
 */
public final class DexEmitter {

    private static final ChineseLogger LOG = ChineseLogger.of(DexEmitter.class);

    private DexEmitter() {
    }

    /**
     * 将整个 ApplicationIR 发射为不可变 ClassDef 列表。
     *
     * @param appIR  应用 IR
     * @param config 混淆配置
     * @return ClassDef 列表
     */
    public static List<ClassDef> emitClasses(ApplicationIR appIR, ObfuscationConfig config) {
        List<ClassDef> result = new ArrayList<>(appIR.getClasses().size());
        ObfuscationConfig.RegisterAllocationMode mode = config.getRegisterAllocationMode();
        boolean preserveDebug = config.isPreserveDebugInfo();

        // 若流水线中存在已修改或合成类（混淆模式），未修改的原始第三方/系统类直接零损耗透传 rawClassDef，
        // 仅对已修改的目标类与合成类执行完整 IR->DEX 重发射；零修改的 roundtrip 模式仍全量走 MethodEmitter。
        boolean anyModified = false;
        for (ClassIR c : appIR.getClasses()) {
            if (c.isModified() || c.isSynthetic()) {
                anyModified = true;
                break;
            }
        }

        for (ClassIR classIR : appIR.getClasses()) {
            if (anyModified && !classIR.isModified() && !classIR.isSynthetic() && classIR.getRawClassDef() != null) {
                result.add(classIR.getRawClassDef());
                continue;
            }
            List<Method> emittedMethods = new ArrayList<>(classIR.getMethods().size());
            for (MethodIR methodIR : classIR.getMethods()) {
                try {
                    emittedMethods.add(MethodEmitter.emit(methodIR, mode, preserveDebug));
                } catch (RuntimeException ex) {
                    if (anyModified && methodIR.getRawMethod() != null) {
                        LOG.warn("方法 {} 发射超限已安全回退原始字节码：{}", methodIR.getSignature(), ex.getMessage());
                        emittedMethods.add(methodIR.getRawMethod());
                    } else {
                        throw ex;
                    }
                }
            }
            ImmutableClassDef classDef = new ImmutableClassDef(
                    classIR.getType(),
                    classIR.getAccessFlags(),
                    classIR.getSuperclass(),
                    classIR.getInterfaces(),
                    preserveDebug ? classIR.getSourceFile() : null,
                    classIR.getAnnotations(),
                    classIR.getFields(),
                    emittedMethods
            );
            result.add(classDef);
        }
        return result;
    }
}
