package io.github.topdeepsk.dexobfuscator.analysis.cha;

import com.android.tools.smali.dexlib2.AccessFlags;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

/**
 * JVM / Dalvik 访问权限检查器，用于验证跨类跳板调用、方法合并与反射代理是否违反访问控制规则。
 */
public final class AccessChecker {

    private final ClassHierarchy hierarchy;

    public AccessChecker(ClassHierarchy hierarchy) {
        this.hierarchy = hierarchy;
    }

    /**
     * 检查位于 callerClass 的代码是否具备访问目标类 targetClass 的权限。
     */
    public boolean canAccessClass(String callerClass, ClassIR targetClass) {
        if (targetClass == null) return false;
        if (callerClass.equals(targetClass.getType())) return true;
        if (AccessFlags.PUBLIC.isSet(targetClass.getAccessFlags())) return true;
        return samePackage(callerClass, targetClass.getType());
    }

    /**
     * 检查位于 callerClass 的代码是否可以直接调用 targetMethod。
     */
    public boolean canAccessMethod(String callerClass, MethodIR targetMethod) {
        if (targetMethod == null) return false;
        String owner = targetMethod.getDefiningClass();
        if (callerClass.equals(owner)) return true;
        ClassIR ownerCls = hierarchy.getClassIR(owner);
        if (ownerCls != null && !canAccessClass(callerClass, ownerCls)) {
            return false;
        }
        int flags = targetMethod.getAccessFlags();
        if (AccessFlags.PUBLIC.isSet(flags)) return true;
        if (AccessFlags.PRIVATE.isSet(flags)) return false;
        if (samePackage(callerClass, owner)) return true;
        return AccessFlags.PROTECTED.isSet(flags) && hierarchy.isSubtypeOf(callerClass, owner);
    }

    public static boolean samePackage(String classA, String classB) {
        return DexTypeUtils.extractPackageName(classA).equals(DexTypeUtils.extractPackageName(classB));
    }
}
