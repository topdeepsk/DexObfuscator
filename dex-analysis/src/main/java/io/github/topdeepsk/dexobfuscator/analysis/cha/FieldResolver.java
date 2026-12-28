package io.github.topdeepsk.dexobfuscator.analysis.cha;

import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;

/**
 * 跨类字段解析器，沿父类及接口链查找字段定义。
 */
public final class FieldResolver {

    private final ClassHierarchy hierarchy;

    public FieldResolver(ClassHierarchy hierarchy) {
        this.hierarchy = hierarchy;
    }

    public Field resolve(FieldReference ref) {
        String cur = ref.getDefiningClass();
        int guard = 0;
        while (cur != null && guard++ < 64) {
            ClassIR cls = hierarchy.getClassIR(cur);
            if (cls == null) {
                return null;
            }
            for (Field f : cls.getFields()) {
                if (f.getName().equals(ref.getName()) && f.getType().equals(ref.getType())) {
                    return f;
                }
            }
            cur = hierarchy.getSuperclass(cur);
        }
        return null;
    }
}
