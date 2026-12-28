package io.github.topdeepsk.dexobfuscator.ir.model;

import com.android.tools.smali.dexlib2.iface.Annotation;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Field;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 类级 IR 容器，维护类元数据、字段列表与方法 IR 列表，支持混淆 Pass 注入新辅助方法或静态字段。
 */
public final class ClassIR {

    private final String type;
    private int accessFlags;
    private final String superclass;
    private final List<String> interfaces;
    private final String sourceFile;
    private final Set<Annotation> annotations;
    private final List<Field> fields;
    private final List<MethodIR> methods;
    private final ClassDef rawClassDef;
    private boolean synthetic;
    private boolean modified;

    public ClassIR(
            String type,
            int accessFlags,
            String superclass,
            List<String> interfaces,
            String sourceFile,
            Set<? extends Annotation> annotations,
            List<Field> fields,
            ClassDef rawClassDef
    ) {
        this.type = type;
        this.accessFlags = accessFlags;
        this.superclass = superclass;
        this.interfaces = interfaces == null ? new ArrayList<>() : new ArrayList<>(interfaces);
        this.sourceFile = sourceFile;
        this.annotations = annotations == null ? new LinkedHashSet<>() : new LinkedHashSet<>(annotations);
        this.fields = fields == null ? new ArrayList<>() : new ArrayList<>(fields);
        this.methods = new ArrayList<>();
        this.rawClassDef = rawClassDef;
    }

    public String getType() {
        return type;
    }

    public int getAccessFlags() {
        return accessFlags;
    }

    public void setAccessFlags(int accessFlags) {
        this.accessFlags = accessFlags;
    }

    public String getSuperclass() {
        return superclass;
    }

    public List<String> getInterfaces() {
        return interfaces;
    }

    public String getSourceFile() {
        return sourceFile;
    }

    public Set<Annotation> getAnnotations() {
        return annotations;
    }

    public List<Field> getFields() {
        return fields;
    }

    public List<MethodIR> getMethods() {
        return methods;
    }

    public ClassDef getRawClassDef() {
        return rawClassDef;
    }

    public boolean isSynthetic() {
        return synthetic;
    }

    public void setSynthetic(boolean synthetic) {
        this.synthetic = synthetic;
        if (synthetic) {
            this.modified = true;
        }
    }

    public boolean isModified() {
        return modified;
    }

    public void markModified() {
        this.modified = true;
    }

    /**
     * 按方法完整签名查找方法 IR。
     *
     * @param signature 方法签名
     * @return 匹配的 MethodIR 或 null
     */
    public MethodIR findMethod(String signature) {
        for (MethodIR m : methods) {
            if (m.getSignature().equals(signature)) {
                return m;
            }
        }
        return null;
    }

    /**
     * 替换指定下标的方法 IR（用于沙箱验证通过后的原子提交）。
     *
     * @param index     方法列表下标
     * @param newMethod 替换后的 MethodIR
     */
    public void replaceMethod(int index, MethodIR newMethod) {
        methods.set(index, newMethod);
        this.modified = true;
    }
}
