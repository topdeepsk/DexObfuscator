package io.github.topdeepsk.dexobfuscator.backend.emit;

import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.ArrayList;
import java.util.List;

/**
 * 应用级 DEX 发射器，将 ApplicationIR 完整转换为 dexlib2 ClassDef 集合。
 */
public final class DexEmitter {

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

        for (ClassIR classIR : appIR.getClasses()) {
            List<Method> emittedMethods = new ArrayList<>(classIR.getMethods().size());
            for (MethodIR methodIR : classIR.getMethods()) {
                emittedMethods.add(MethodEmitter.emit(methodIR, mode, preserveDebug));
            }
            ImmutableClassDef classDef = new ImmutableClassDef(
                    classIR.getType(),
                    classIR.getAccessFlags(),
                    classIR.getSuperclass(),
                    classIR.getInterfaces(),
                    classIR.getSourceFile(),
                    classIR.getAnnotations(),
                    classIR.getFields(),
                    emittedMethods
            );
            result.add(classDef);
        }
        return result;
    }
}
