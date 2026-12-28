package io.github.topdeepsk.dexobfuscator.backend.multidex;

import com.android.tools.smali.dexlib2.iface.Annotation;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.DualReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.iface.reference.TypeReference;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * DEX 引用计数统计器，精确统计单个 ClassDef 引入的 method_ids、field_ids、type_ids 与 string_ids 集合，
 * 供 MultiDex 65535 容量上限分包器实时监控使用。
 */
public final class DexReferenceCounter {

    /** 单个类或分区的四类 DEX 索引集合 */
    public static final class ReferenceFootprint {
        private final Set<String> methodIds = new LinkedHashSet<>();
        private final Set<String> fieldIds = new LinkedHashSet<>();
        private final Set<String> typeIds = new LinkedHashSet<>();
        private final Set<String> stringIds = new LinkedHashSet<>();

        public Set<String> getMethodIds() {
            return methodIds;
        }

        public Set<String> getFieldIds() {
            return fieldIds;
        }

        public Set<String> getTypeIds() {
            return typeIds;
        }

        public Set<String> getStringIds() {
            return stringIds;
        }

        public void mergeFrom(ReferenceFootprint other) {
            this.methodIds.addAll(other.methodIds);
            this.fieldIds.addAll(other.fieldIds);
            this.typeIds.addAll(other.typeIds);
            this.stringIds.addAll(other.stringIds);
        }

        public boolean wouldExceed(ReferenceFootprint addition, int maxMethods, int maxFields, int maxTypes, int maxStrings) {
            return unionSize(this.methodIds, addition.methodIds) > maxMethods
                    || unionSize(this.fieldIds, addition.fieldIds) > maxFields
                    || unionSize(this.typeIds, addition.typeIds) > maxTypes
                    || unionSize(this.stringIds, addition.stringIds) > maxStrings;
        }

        private static int unionSize(Set<String> base, Set<String> add) {
            int size = base.size();
            for (String item : add) {
                if (!base.contains(item)) {
                    size++;
                }
            }
            return size;
        }
    }

    private DexReferenceCounter() {
    }

    /**
     * 统计单个 ClassDef 对 DEX 四大常量池索引表的占用足迹。
     */
    public static ReferenceFootprint measureClass(ClassDef classDef) {
        ReferenceFootprint fp = new ReferenceFootprint();
        addType(fp, classDef.getType());
        if (classDef.getSuperclass() != null) addType(fp, classDef.getSuperclass());
        for (String iface : classDef.getInterfaces()) addType(fp, iface);
        if (classDef.getSourceFile() != null) fp.stringIds.add(classDef.getSourceFile());
        for (Annotation ann : classDef.getAnnotations()) addType(fp, ann.getType());

        for (Field f : classDef.getFields()) {
            addField(fp, f);
            for (Annotation ann : f.getAnnotations()) addType(fp, ann.getType());
        }
        for (Method m : classDef.getMethods()) {
            addMethod(fp, m);
            for (Annotation ann : m.getAnnotations()) addType(fp, ann.getType());
            MethodImplementation impl = m.getImplementation();
            if (impl != null) {
                for (Instruction instr : impl.getInstructions()) {
                    if (instr instanceof ReferenceInstruction ri) {
                        recordReference(fp, ri.getReference());
                    }
                    if (instr instanceof DualReferenceInstruction dri) {
                        recordReference(fp, dri.getReference2());
                    }
                }
            }
        }
        return fp;
    }

    private static void recordReference(ReferenceFootprint fp, Reference ref) {
        if (ref instanceof MethodReference mr) {
            addMethod(fp, mr);
        } else if (ref instanceof FieldReference fr) {
            addField(fp, fr);
        } else if (ref instanceof TypeReference tr) {
            addType(fp, tr.getType());
        } else if (ref instanceof StringReference sr) {
            fp.stringIds.add(sr.getString());
        }
    }

    private static void addMethod(ReferenceFootprint fp, MethodReference mr) {
        StringBuilder sig = new StringBuilder();
        sig.append(mr.getDefiningClass()).append("->").append(mr.getName()).append('(');
        addType(fp, mr.getDefiningClass());
        fp.stringIds.add(mr.getName());
        for (CharSequence p : mr.getParameterTypes()) {
            String ps = p.toString();
            sig.append(ps);
            addType(fp, ps);
        }
        sig.append(')').append(mr.getReturnType());
        addType(fp, mr.getReturnType());
        fp.methodIds.add(sig.toString());
    }

    private static void addField(ReferenceFootprint fp, FieldReference fr) {
        addType(fp, fr.getDefiningClass());
        addType(fp, fr.getType());
        fp.stringIds.add(fr.getName());
        fp.fieldIds.add(fr.getDefiningClass() + "->" + fr.getName() + ":" + fr.getType());
    }

    private static void addType(ReferenceFootprint fp, String type) {
        if (type != null && !type.isEmpty()) {
            fp.typeIds.add(type);
            fp.stringIds.add(type);
        }
    }
}
