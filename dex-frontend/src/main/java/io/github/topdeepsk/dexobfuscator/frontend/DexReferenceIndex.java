package io.github.topdeepsk.dexobfuscator.frontend;

import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.DualReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.iface.reference.TypeReference;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 跨 DEX 全局引用索引，统计全应用定义的类/字段/方法及各指令引用的类型、字段、方法与字符串常量。
 */
public final class DexReferenceIndex {

    private final Map<String, DexClassInfo> definedClasses;
    private final Map<String, DexMethodInfo> definedMethods;
    private final Map<String, DexFieldInfo> definedFields;
    private final Set<String> referencedTypes;
    private final Set<String> referencedMethods;
    private final Set<String> referencedFields;
    private final Set<String> referencedStrings;
    private final Map<String, Set<String>> classDependencies;

    private DexReferenceIndex(
            Map<String, DexClassInfo> definedClasses,
            Map<String, DexMethodInfo> definedMethods,
            Map<String, DexFieldInfo> definedFields,
            Set<String> referencedTypes,
            Set<String> referencedMethods,
            Set<String> referencedFields,
            Set<String> referencedStrings,
            Map<String, Set<String>> classDependencies
    ) {
        this.definedClasses = Collections.unmodifiableMap(definedClasses);
        this.definedMethods = Collections.unmodifiableMap(definedMethods);
        this.definedFields = Collections.unmodifiableMap(definedFields);
        this.referencedTypes = Collections.unmodifiableSet(referencedTypes);
        this.referencedMethods = Collections.unmodifiableSet(referencedMethods);
        this.referencedFields = Collections.unmodifiableSet(referencedFields);
        this.referencedStrings = Collections.unmodifiableSet(referencedStrings);
        this.classDependencies = Collections.unmodifiableMap(classDependencies);
    }

    /**
     * 遍历整个应用程序构建跨 DEX 引用索引。
     *
     * @param application 应用视图
     * @return 构建完成的全局引用索引
     */
    public static DexReferenceIndex build(DexApplication application) {
        Map<String, DexClassInfo> classes = new LinkedHashMap<>();
        Map<String, DexMethodInfo> methods = new LinkedHashMap<>();
        Map<String, DexFieldInfo> fields = new LinkedHashMap<>();
        Set<String> types = new LinkedHashSet<>();
        Set<String> refMethods = new LinkedHashSet<>();
        Set<String> refFields = new LinkedHashSet<>();
        Set<String> refStrings = new LinkedHashSet<>();
        Map<String, Set<String>> deps = new LinkedHashMap<>();

        for (DexClassInfo cls : application.getAllClasses()) {
            classes.put(cls.getType(), cls);
            types.add(cls.getType());
            Set<String> classDep = new LinkedHashSet<>();
            if (cls.getSuperclass() != null) {
                types.add(cls.getSuperclass());
                classDep.add(cls.getSuperclass());
            }
            for (String iface : cls.getInterfaces()) {
                types.add(iface);
                classDep.add(iface);
            }
            for (DexFieldInfo field : cls.getFields()) {
                fields.put(field.getSignature(), field);
                types.add(field.getType());
                classDep.add(field.getType());
            }
            for (DexMethodInfo method : cls.getAllMethods()) {
                methods.put(method.getSignature(), method);
                types.add(method.getReturnType());
                for (String p : method.getParameterTypes()) {
                    types.add(p);
                }
                MethodImplementation impl = method.getImplementation();
                if (impl != null) {
                    for (Instruction instr : impl.getInstructions()) {
                        if (instr instanceof ReferenceInstruction refInstr) {
                            recordReference(refInstr.getReference(), types, refMethods, refFields, refStrings, classDep);
                        }
                        if (instr instanceof DualReferenceInstruction dualRef) {
                            recordReference(dualRef.getReference2(), types, refMethods, refFields, refStrings, classDep);
                        }
                    }
                }
            }
            classDep.remove(cls.getType());
            deps.put(cls.getType(), Collections.unmodifiableSet(classDep));
        }

        return new DexReferenceIndex(classes, methods, fields, types, refMethods, refFields, refStrings, deps);
    }

    private static void recordReference(
            Reference reference,
            Set<String> types,
            Set<String> refMethods,
            Set<String> refFields,
            Set<String> refStrings,
            Set<String> classDep
    ) {
        if (reference instanceof MethodReference mr) {
            List<String> params = new ArrayList<>();
            for (CharSequence cs : mr.getParameterTypes()) {
                params.add(cs.toString());
                types.add(cs.toString());
            }
            refMethods.add(DexTypeUtils.formatMethodSignature(mr.getDefiningClass(), mr.getName(), params, mr.getReturnType()));
            types.add(mr.getDefiningClass());
            types.add(mr.getReturnType());
            classDep.add(mr.getDefiningClass());
        } else if (reference instanceof FieldReference fr) {
            refFields.add(fr.getDefiningClass() + "->" + fr.getName() + ":" + fr.getType());
            types.add(fr.getDefiningClass());
            types.add(fr.getType());
            classDep.add(fr.getDefiningClass());
        } else if (reference instanceof TypeReference tr) {
            types.add(tr.getType());
            classDep.add(tr.getType());
        } else if (reference instanceof StringReference sr) {
            refStrings.add(sr.getString());
        } else if (reference instanceof CallSiteReference csr) {
            refStrings.add(csr.getMethodName());
        }
    }

    public Map<String, DexClassInfo> getDefinedClasses() {
        return definedClasses;
    }

    public Map<String, DexMethodInfo> getDefinedMethods() {
        return definedMethods;
    }

    public Map<String, DexFieldInfo> getDefinedFields() {
        return definedFields;
    }

    public Set<String> getReferencedTypes() {
        return referencedTypes;
    }

    public Set<String> getReferencedMethods() {
        return referencedMethods;
    }

    public Set<String> getReferencedFields() {
        return referencedFields;
    }

    public Set<String> getReferencedStrings() {
        return referencedStrings;
    }

    public Set<String> getDependenciesOf(String classType) {
        return classDependencies.getOrDefault(classType, Set.of());
    }

    public boolean isDefinedClass(String typeDescriptor) {
        return definedClasses.containsKey(typeDescriptor);
    }
}
