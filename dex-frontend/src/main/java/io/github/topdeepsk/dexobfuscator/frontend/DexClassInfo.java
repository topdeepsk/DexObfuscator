package io.github.topdeepsk.dexobfuscator.frontend;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.iface.Annotation;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * DEX 类定义只读视图，封装类元数据、字段、直接方法与虚方法。
 */
public final class DexClassInfo {

    private final ClassDef rawClassDef;
    private final String type;
    private final String javaName;
    private final String packageName;
    private final String superclass;
    private final List<String> interfaces;
    private final String sourceFile;
    private final int accessFlags;
    private final Set<String> annotationTypes;
    private final List<DexFieldInfo> fields;
    private final List<DexMethodInfo> directMethods;
    private final List<DexMethodInfo> virtualMethods;
    private final List<DexMethodInfo> allMethods;

    public DexClassInfo(ClassDef rawClassDef) {
        this.rawClassDef = rawClassDef;
        this.type = rawClassDef.getType();
        this.javaName = DexTypeUtils.descriptorToJavaName(this.type);
        this.packageName = DexTypeUtils.extractPackageName(this.type);
        this.superclass = rawClassDef.getSuperclass();
        this.interfaces = Collections.unmodifiableList(new ArrayList<>(rawClassDef.getInterfaces()));
        this.sourceFile = rawClassDef.getSourceFile();
        this.accessFlags = rawClassDef.getAccessFlags();

        Set<String> ann = new LinkedHashSet<>();
        for (Annotation annotation : rawClassDef.getAnnotations()) {
            ann.add(annotation.getType());
        }
        this.annotationTypes = Collections.unmodifiableSet(ann);

        List<DexFieldInfo> fieldList = new ArrayList<>();
        for (Field field : rawClassDef.getFields()) {
            fieldList.add(new DexFieldInfo(field));
        }
        this.fields = Collections.unmodifiableList(fieldList);

        List<DexMethodInfo> directList = new ArrayList<>();
        for (Method method : rawClassDef.getDirectMethods()) {
            directList.add(new DexMethodInfo(method));
        }
        this.directMethods = Collections.unmodifiableList(directList);

        List<DexMethodInfo> virtualList = new ArrayList<>();
        for (Method method : rawClassDef.getVirtualMethods()) {
            virtualList.add(new DexMethodInfo(method));
        }
        this.virtualMethods = Collections.unmodifiableList(virtualList);

        List<DexMethodInfo> all = new ArrayList<>(directList.size() + virtualList.size());
        all.addAll(directList);
        all.addAll(virtualList);
        this.allMethods = Collections.unmodifiableList(all);
    }

    public ClassDef getRawClassDef() {
        return rawClassDef;
    }

    public String getType() {
        return type;
    }

    public String getJavaName() {
        return javaName;
    }

    public String getPackageName() {
        return packageName;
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

    public int getAccessFlags() {
        return accessFlags;
    }

    public Set<String> getAnnotationTypes() {
        return annotationTypes;
    }

    public List<DexFieldInfo> getFields() {
        return fields;
    }

    public List<DexMethodInfo> getDirectMethods() {
        return directMethods;
    }

    public List<DexMethodInfo> getVirtualMethods() {
        return virtualMethods;
    }

    public List<DexMethodInfo> getAllMethods() {
        return allMethods;
    }

    public boolean isInterface() {
        return AccessFlags.INTERFACE.isSet(accessFlags);
    }

    public boolean isAbstract() {
        return AccessFlags.ABSTRACT.isSet(accessFlags);
    }

    public boolean isAnnotation() {
        return AccessFlags.ANNOTATION.isSet(accessFlags);
    }

    public boolean isEnum() {
        return AccessFlags.ENUM.isSet(accessFlags);
    }

    public boolean isPublic() {
        return AccessFlags.PUBLIC.isSet(accessFlags);
    }
}
