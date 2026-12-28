package io.github.topdeepsk.dexobfuscator.analysis.cha;

import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 跨类方法解析器，依据 CHA 沿继承链解析直接调用与虚方法/接口调用的可能目标集合。
 */
public final class MethodResolver {

    private final ClassHierarchy hierarchy;

    public MethodResolver(ClassHierarchy hierarchy) {
        this.hierarchy = hierarchy;
    }

    /**
     * 沿父类链向上解析方法声明（静态/直接/虚调用精确声明）。
     */
    public MethodIR resolveExactOrSuper(MethodReference ref) {
        List<String> params = new ArrayList<>();
        for (CharSequence cs : ref.getParameterTypes()) {
            params.add(cs.toString());
        }
        String cur = ref.getDefiningClass();
        int guard = 0;
        while (cur != null && guard++ < 64) {
            ClassIR cls = hierarchy.getClassIR(cur);
            if (cls == null) {
                return null;
            }
            for (MethodIR m : cls.getMethods()) {
                if (m.getName().equals(ref.getName())
                        && m.getReturnType().equals(ref.getReturnType())
                        && m.getParameterTypes().equals(params)) {
                    return m;
                }
            }
            cur = hierarchy.getSuperclass(cur);
        }
        return null;
    }

    /**
     * 解析虚方法或接口调用在应用内部所有可能的动态派发目标。
     */
    public Set<MethodIR> resolveVirtualTargets(MethodReference ref) {
        Set<MethodIR> targets = new LinkedHashSet<>();
        MethodIR base = resolveExactOrSuper(ref);
        if (base != null && !base.isAbstract()) {
            targets.add(base);
        }
        List<String> params = new ArrayList<>();
        for (CharSequence cs : ref.getParameterTypes()) {
            params.add(cs.toString());
        }
        for (String subtype : hierarchy.getAllSubtypes(ref.getDefiningClass())) {
            ClassIR cls = hierarchy.getClassIR(subtype);
            if (cls == null) continue;
            for (MethodIR m : cls.getMethods()) {
                if (!m.isStatic() && !m.isPrivate() && !m.isAbstract()
                        && m.getName().equals(ref.getName())
                        && m.getReturnType().equals(ref.getReturnType())
                        && m.getParameterTypes().equals(params)) {
                    targets.add(m);
                }
            }
        }
        return targets;
    }
}
