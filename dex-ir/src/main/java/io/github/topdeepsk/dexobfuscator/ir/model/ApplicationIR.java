package io.github.topdeepsk.dexobfuscator.ir.model;

import io.github.topdeepsk.dexobfuscator.frontend.DexApplication;
import io.github.topdeepsk.dexobfuscator.frontend.DexVersionInfo;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 应用程序级 IR 容器，聚合所有 ClassIR 并支持注册由 SyntheticInjector 生成的合成辅助类。
 */
public final class ApplicationIR {

    private final DexApplication sourceApplication;
    private final DexVersionInfo versionInfo;
    private final List<ClassIR> classes;
    private final Map<String, ClassIR> classMap;

    public ApplicationIR(DexApplication sourceApplication, DexVersionInfo versionInfo) {
        this.sourceApplication = sourceApplication;
        this.versionInfo = versionInfo;
        this.classes = new ArrayList<>();
        this.classMap = new LinkedHashMap<>();
    }

    public DexApplication getSourceApplication() {
        return sourceApplication;
    }

    public DexVersionInfo getVersionInfo() {
        return versionInfo;
    }

    public List<ClassIR> getClasses() {
        return classes;
    }

    public ClassIR findClass(String typeDescriptor) {
        return classMap.get(typeDescriptor);
    }

    public void addClass(ClassIR classIR) {
        if (!classMap.containsKey(classIR.getType())) {
            classes.add(classIR);
            classMap.put(classIR.getType(), classIR);
        }
    }

    public int getTotalMethodCount() {
        int count = 0;
        for (ClassIR cls : classes) {
            count += cls.getMethods().size();
        }
        return count;
    }

    public int getTotalInstructionCount() {
        int count = 0;
        for (ClassIR cls : classes) {
            for (MethodIR m : cls.getMethods()) {
                count += m.getTotalInstructionCount();
            }
        }
        return count;
    }
}
