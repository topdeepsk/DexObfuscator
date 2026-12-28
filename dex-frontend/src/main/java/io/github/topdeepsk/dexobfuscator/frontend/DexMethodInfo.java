package io.github.topdeepsk.dexobfuscator.frontend;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.iface.Annotation;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * DEX 方法元信息只读视图，准确区分普通方法、构造方法 &lt;init&gt;、静态初始化 &lt;clinit&gt;、native 与 abstract 方法。
 */
public final class DexMethodInfo {

    private final Method rawMethod;
    private final String definingClass;
    private final String name;
    private final List<String> parameterTypes;
    private final String returnType;
    private final String signature;
    private final int accessFlags;
    private final Set<String> annotationTypes;
    private final int parameterRegisterCount;
    private final int registerCount;
    private final int instructionCount;
    private final int tryBlockCount;

    public DexMethodInfo(Method rawMethod) {
        this.rawMethod = rawMethod;
        this.definingClass = rawMethod.getDefiningClass();
        this.name = rawMethod.getName();
        List<String> params = new ArrayList<>();
        for (CharSequence cs : rawMethod.getParameterTypes()) {
            params.add(cs.toString());
        }
        this.parameterTypes = Collections.unmodifiableList(params);
        this.returnType = rawMethod.getReturnType();
        this.signature = DexTypeUtils.formatMethodSignature(definingClass, name, this.parameterTypes, returnType);
        this.accessFlags = rawMethod.getAccessFlags();

        Set<String> ann = new LinkedHashSet<>();
        for (Annotation annotation : rawMethod.getAnnotations()) {
            ann.add(annotation.getType());
        }
        this.annotationTypes = Collections.unmodifiableSet(ann);
        this.parameterRegisterCount = DexTypeUtils.calculateParameterRegisterCount(isStatic(), this.parameterTypes);

        MethodImplementation impl = rawMethod.getImplementation();
        if (impl != null) {
            this.registerCount = impl.getRegisterCount();
            int count = 0;
            for (Instruction ignored : impl.getInstructions()) {
                count++;
            }
            this.instructionCount = count;
            this.tryBlockCount = impl.getTryBlocks().size();
        } else {
            this.registerCount = 0;
            this.instructionCount = 0;
            this.tryBlockCount = 0;
        }
    }

    public Method getRawMethod() {
        return rawMethod;
    }

    public MethodImplementation getImplementation() {
        return rawMethod.getImplementation();
    }

    public boolean hasImplementation() {
        return rawMethod.getImplementation() != null;
    }

    public String getDefiningClass() {
        return definingClass;
    }

    public String getName() {
        return name;
    }

    public List<String> getParameterTypes() {
        return parameterTypes;
    }

    public String getReturnType() {
        return returnType;
    }

    public String getSignature() {
        return signature;
    }

    public int getAccessFlags() {
        return accessFlags;
    }

    public Set<String> getAnnotationTypes() {
        return annotationTypes;
    }

    public int getParameterRegisterCount() {
        return parameterRegisterCount;
    }

    public int getRegisterCount() {
        return registerCount;
    }

    public int getInstructionCount() {
        return instructionCount;
    }

    public int getTryBlockCount() {
        return tryBlockCount;
    }

    public boolean isConstructor() {
        return "<init>".equals(name) || AccessFlags.CONSTRUCTOR.isSet(accessFlags) && "<init>".equals(name);
    }

    public boolean isStaticInitializer() {
        return "<clinit>".equals(name);
    }

    public boolean isStatic() {
        return AccessFlags.STATIC.isSet(accessFlags);
    }

    public boolean isPrivate() {
        return AccessFlags.PRIVATE.isSet(accessFlags);
    }

    public boolean isPublic() {
        return AccessFlags.PUBLIC.isSet(accessFlags);
    }

    public boolean isProtected() {
        return AccessFlags.PROTECTED.isSet(accessFlags);
    }

    public boolean isFinal() {
        return AccessFlags.FINAL.isSet(accessFlags);
    }

    public boolean isAbstract() {
        return AccessFlags.ABSTRACT.isSet(accessFlags);
    }

    public boolean isNative() {
        return AccessFlags.NATIVE.isSet(accessFlags);
    }

    public boolean isSynthetic() {
        return AccessFlags.SYNTHETIC.isSet(accessFlags);
    }

    public boolean isBridge() {
        return AccessFlags.BRIDGE.isSet(accessFlags);
    }

    public boolean isSynchronized() {
        return AccessFlags.SYNCHRONIZED.isSet(accessFlags) || AccessFlags.DECLARED_SYNCHRONIZED.isSet(accessFlags);
    }

    public boolean isDirectMethod() {
        return isStatic() || isPrivate() || isConstructor() || isStaticInitializer();
    }
}
