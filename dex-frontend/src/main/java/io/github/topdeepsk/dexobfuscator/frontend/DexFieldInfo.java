package io.github.topdeepsk.dexobfuscator.frontend;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.iface.Annotation;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.value.EncodedValue;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * DEX 字段元信息只读视图。
 */
public final class DexFieldInfo {

    private final Field rawField;
    private final String definingClass;
    private final String name;
    private final String type;
    private final int accessFlags;
    private final EncodedValue initialValue;
    private final Set<String> annotationTypes;

    public DexFieldInfo(Field rawField) {
        this.rawField = rawField;
        this.definingClass = rawField.getDefiningClass();
        this.name = rawField.getName();
        this.type = rawField.getType();
        this.accessFlags = rawField.getAccessFlags();
        this.initialValue = rawField.getInitialValue();
        Set<String> ann = new LinkedHashSet<>();
        for (Annotation annotation : rawField.getAnnotations()) {
            ann.add(annotation.getType());
        }
        this.annotationTypes = Collections.unmodifiableSet(ann);
    }

    public Field getRawField() {
        return rawField;
    }

    public String getDefiningClass() {
        return definingClass;
    }

    public String getName() {
        return name;
    }

    public String getType() {
        return type;
    }

    public int getAccessFlags() {
        return accessFlags;
    }

    public EncodedValue getInitialValue() {
        return initialValue;
    }

    public Set<String> getAnnotationTypes() {
        return annotationTypes;
    }

    public boolean isStatic() {
        return AccessFlags.STATIC.isSet(accessFlags);
    }

    public boolean isFinal() {
        return AccessFlags.FINAL.isSet(accessFlags);
    }

    public boolean isPrivate() {
        return AccessFlags.PRIVATE.isSet(accessFlags);
    }

    public boolean isPublic() {
        return AccessFlags.PUBLIC.isSet(accessFlags);
    }

    public String getSignature() {
        return definingClass + "->" + name + ":" + type;
    }
}
