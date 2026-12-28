package io.github.topdeepsk.dexobfuscator.analysis.cha;

import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * 跨 MultiDex 类继承层次分析（CHA），维护父类链、直接子类、接口实现关系与方法覆写关系。
 */
public final class ClassHierarchy {

    private final Map<String, ClassIR> classes;
    private final Map<String, String> superClassMap;
    private final Map<String, Set<String>> directSubclasses;
    private final Map<String, Set<String>> interfaceImplementors;

    private ClassHierarchy(
            Map<String, ClassIR> classes,
            Map<String, String> superClassMap,
            Map<String, Set<String>> directSubclasses,
            Map<String, Set<String>> interfaceImplementors
    ) {
        this.classes = Collections.unmodifiableMap(classes);
        this.superClassMap = Collections.unmodifiableMap(superClassMap);
        this.directSubclasses = Collections.unmodifiableMap(directSubclasses);
        this.interfaceImplementors = Collections.unmodifiableMap(interfaceImplementors);
    }

    public static ClassHierarchy build(ApplicationIR app) {
        Map<String, ClassIR> clsMap = new LinkedHashMap<>();
        Map<String, String> superMap = new LinkedHashMap<>();
        Map<String, Set<String>> subMap = new LinkedHashMap<>();
        Map<String, Set<String>> implMap = new LinkedHashMap<>();

        for (ClassIR cls : app.getClasses()) {
            clsMap.put(cls.getType(), cls);
            if (cls.getSuperclass() != null) {
                superMap.put(cls.getType(), cls.getSuperclass());
                subMap.computeIfAbsent(cls.getSuperclass(), k -> new LinkedHashSet<>()).add(cls.getType());
            }
            for (String iface : cls.getInterfaces()) {
                implMap.computeIfAbsent(iface, k -> new LinkedHashSet<>()).add(cls.getType());
            }
        }
        return new ClassHierarchy(clsMap, superMap, subMap, implMap);
    }

    public ClassIR getClassIR(String typeDescriptor) {
        return classes.get(typeDescriptor);
    }

    public boolean isDefined(String typeDescriptor) {
        return classes.containsKey(typeDescriptor);
    }

    public String getSuperclass(String typeDescriptor) {
        return superClassMap.get(typeDescriptor);
    }

    /**
     * 获取所有已知子类与接口实现类（传递闭包）。
     */
    public Set<String> getAllSubtypes(String typeDescriptor) {
        Set<String> result = new LinkedHashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(typeDescriptor);
        while (!queue.isEmpty()) {
            String cur = queue.poll();
            for (String sub : directSubclasses.getOrDefault(cur, Set.of())) {
                if (result.add(sub)) queue.add(sub);
            }
            for (String impl : interfaceImplementors.getOrDefault(cur, Set.of())) {
                if (result.add(impl)) queue.add(impl);
            }
        }
        return result;
    }

    /**
     * 判断 childType 是否是 parentType 的子类型（未知外部类型采取保守判定）。
     */
    public boolean isSubtypeOf(String childType, String parentType) {
        if (childType == null || parentType == null) return false;
        if (childType.equals(parentType) || "Ljava/lang/Object;".equals(parentType)) return true;
        Set<String> visited = new LinkedHashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(childType);
        visited.add(childType);
        while (!queue.isEmpty()) {
            String cur = queue.poll();
            String sup = superClassMap.get(cur);
            if (sup != null) {
                if (sup.equals(parentType)) return true;
                if (visited.add(sup)) queue.add(sup);
            }
            ClassIR cls = classes.get(cur);
            if (cls != null) {
                for (String iface : cls.getInterfaces()) {
                    if (iface.equals(parentType)) return true;
                    if (visited.add(iface)) queue.add(iface);
                }
            }
        }
        return false;
    }

    /**
     * 判断某个方法是否在父类/接口中被覆写，或在子类中被进一步覆写。
     */
    public boolean isOverriddenOrOverrides(MethodIR method) {
        if (method.isStatic() || method.isPrivate() || method.isConstructor() || method.isStaticInitializer()) {
            return false;
        }
        String nameAndDesc = method.getName() + "(" + String.join("", method.getParameterTypes()) + ")" + method.getReturnType();
        // 检查父类与接口（若父类不在应用内，则对非 final 方法保守视作可能覆写外部框架方法）
        String sup = superClassMap.get(method.getDefiningClass());
        if (sup != null && !classes.containsKey(sup) && !"Ljava/lang/Object;".equals(sup)) {
            return true;
        }
        for (String subtype : getAllSubtypes(method.getDefiningClass())) {
            ClassIR subCls = classes.get(subtype);
            if (subCls == null) continue;
            for (MethodIR m : subCls.getMethods()) {
                if (!m.isStatic() && !m.isPrivate()) {
                    String sig = m.getName() + "(" + String.join("", m.getParameterTypes()) + ")" + m.getReturnType();
                    if (sig.equals(nameAndDesc)) {
                        return true;
                    }
                }
            }
        }
        String cur = sup;
        int guard = 0;
        while (cur != null && guard++ < 64) {
            ClassIR supCls = classes.get(cur);
            if (supCls == null) break;
            for (MethodIR m : supCls.getMethods()) {
                if (!m.isStatic() && !m.isPrivate()) {
                    String sig = m.getName() + "(" + String.join("", m.getParameterTypes()) + ")" + m.getReturnType();
                    if (sig.equals(nameAndDesc)) {
                        return true;
                    }
                }
            }
            cur = superClassMap.get(cur);
        }
        return false;
    }
}
